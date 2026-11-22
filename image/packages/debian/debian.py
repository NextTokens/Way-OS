#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""GUEST ONLY, on the Debian base. The image builder's package step (image/packages/guest.py)
with the Debian base's package sources:

    python3 -I packages/debian.py sync [package ...] | enforce | seal

The step itself (one solver run for the list and the build tools, every installed version the
snapshot's, the installed set equal to the list, the seal) is guest.py's, loaded from beside this
file and unchanged; this file replaces only what names the default base's sources:
  - during the build the only package sources are Debian's two archives at the pinned snapshot,
    as tools/instance/debian/apt-snapshot.sh wrote them (way-snapshot.sources: the archive and
    the security archive, each with its own one-key keyring), and every index APT fetched comes
    from one of the two; immediately before each package transaction the lists in use are checked
    against the pinned indexes again (index_check), and none is ever fetched again;
  - the image ships the two archives' entry disabled (debian.sources), the refusing preference
    with this base's wording, and none of the builder's sources, keyrings or settings;
  - the cleanup after the purge removes what the Debian cloud image leaves outside its packages
    (cloud-init's network configuration), not the default base's leftovers.
The image kind (packages/kind) and the archive values (packages/archive.env, written by
image/build.sh) are read as guest.py reads them.
"""
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys

# Beside this file in the payload (packages/); one folder up in the repository (the host tests).
_GUEST = Path(__file__).with_name('guest.py')
if not _GUEST.is_file():
    _GUEST = Path(__file__).resolve().parent.parent / 'guest.py'
_SPEC = importlib.util.spec_from_file_location('way_packages_guest', _GUEST)
guest = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(guest)

# The package-source step's own file (tools/instance/debian/apt-snapshot.sh), the only source
# while the image is built; then the file the image ships, disabled.
STEP_SOURCES = Path('/etc/apt/sources.list.d/way-snapshot.sources')
SHIPPED = Path('/etc/apt/sources.list.d/debian.sources')
STEP_KEYRINGS = (Path('/etc/apt/keyrings/way-archive.pgp'), Path('/etc/apt/keyrings/way-security.pgp'))
PACKAGE_KEYRINGS = (Path('/usr/share/keyrings/debian-archive-keyring.pgp'),
                    Path('/usr/share/keyrings/debian-archive-keyring.gpg'))
# What the Debian cloud image leaves outside its packages once cloud-init is purged: the network
# configuration cloud-init wrote for the builder instance (NetworkManager, of the list, manages
# the wired card by itself; the image keeps no network layer of the earlier base).
CLOUD_LEFTOVERS = (Path('/etc/network/interfaces.d/50-cloud-init'),
                   Path('/etc/systemd/network/10-cloud-init-eth0.network'),
                   Path('/etc/netplan/50-cloud-init.yaml'),
                   Path('/etc/netplan/90-default.yaml'))

# Folders a refused package leaves behind once purged (netplan.io: an empty /etc/netplan, and the
# compiled Python files of its command under /usr/share/netplan, whose sources went with it); each
# goes when no installed package owns it (image/packages/check.py --base debian fails a compiled
# Python file whose source is absent).
REFUSED_LEFTOVERS = (Path('/usr/share/netplan'), Path('/etc/netplan'))

guest.SOURCES = STEP_SOURCES
# This project's own packages are built in the builder guest (image/debian/brand.sh, called by
# image/debian/builder.sh brand_build), not staged on the payload: the package step reads them
# where that build put them, the results disk's way-brand folder, which the target root has bound
# at the same path (/way/results).
guest.OWN_DEBS = guest.RESULTS / 'way-brand'
# No account or group of a purged Debian package is known to be left behind.
guest.LEFTOVER_USERS = ()
guest.LEFTOVER_GROUPS = ()
# guest.py writes its own network file only where the default base's cloud network file was;
# the Debian image has no netplan (see CLOUD_LEFTOVERS).
guest.NETPLAN_CLOUD = Path('/nonexistent/way-no-netplan-on-debian')


def archives(values):
    """(address of the archive at the snapshot, its suites) for both archives."""
    snapshot = values['WL_ARCHIVE_SNAPSHOT']
    return [(values['WL_ARCHIVE_URL'].rstrip('/') + '/' + snapshot + '/', values['WL_ARCHIVE_SUITES']),
            (values['WL_ARCHIVE_SECURITY_URL'].rstrip('/') + '/' + snapshot + '/',
             values['WL_ARCHIVE_SECURITY_SUITES'])]


def sources_check(values):
    """The guest's only sources are the two archives at the snapshot, from the step."""
    legacy = Path('/etc/apt/sources.list')
    active = [line for line in (legacy.read_text() if legacy.exists() else '').splitlines()
              if line.strip() and not line.lstrip().startswith('#')]
    others = sorted(path.name for path in STEP_SOURCES.parent.iterdir() if path != STEP_SOURCES)
    text = STEP_SOURCES.read_text() if STEP_SOURCES.exists() else ''
    named = re.findall(r'^URIs: (.*)$', text, re.M)
    if active or others or sorted(named) != sorted(url for url, _ in archives(values)) or 'Enabled: no' in text:
        guest.fail('the two archives at the snapshot are not the only package sources '
                   '(run .way-apt-snapshot.sh first)')


def snapshot_lists(values):
    """The index files apt fetched, all of which must come from one of the two archives."""
    prefixes = [re.sub(r'^https?://', '', url.rstrip('/')).replace('/', '_') + '_' for url, _ in archives(values)]
    files = sorted(path for path in guest.LISTS.iterdir() if path.is_file() and
                   path.name not in ('lock',) and not path.name.startswith('auxfiles'))
    strangers = [path.name for path in files if not path.name.startswith(tuple(prefixes))]
    if strangers:
        guest.fail(f'package indexes from another source than the snapshot: {strangers[:3]}')
    for prefix in prefixes:
        if not any(path.name.startswith(prefix) and path.name.endswith('InRelease') for path in files):
            guest.fail(f'no signed snapshot index (InRelease) was fetched from {prefix}')
    return files


def index_check(step):
    """Immediately before each package transaction of the step: the indexes in use are the pinned
    ones, and every list is the file they name (the package-source step's --recheck; it fetches
    nothing, and withdraws every source when they are not)."""
    done = subprocess.run(['sh', str(guest.PAYLOAD / '.way-apt-snapshot.sh'), '--recheck', step],
                          stdin=subprocess.DEVNULL)
    if done.returncode:
        guest.fail(f'the package indexes in use are not the pinned ones (before {step})')


def keyring():
    for path in PACKAGE_KEYRINGS:
        if path.is_file():
            return path
    guest.fail('debian-archive-keyring ships no keyring')
    return None


def sources_text(values):
    """The archive entry the image ships: Debian's two archives at the snapshot, disabled."""
    text = ('# The packages of this image are Debian packages, unmodified, installed from Debian\'s\n'
            f'# archives as the snapshot service holds them at {values["WL_ARCHIVE_SNAPSHOT"]} (snapshot.debian.org).\n'
            '# These entries are disabled: WayLinux has no package updates yet, and packages from\n'
            '# the archives would replace WayLinux files and bring back what the image leaves\n'
            '# out (see /etc/apt/preferences.d/waylinux-refused.pref).\n')
    path = keyring()
    for url, suites in archives(values):
        text += ('\nTypes: deb\n'
                 f'URIs: {url}\n'
                 f'Suites: {suites}\n'
                 f'Components: {values["WL_ARCHIVE_COMPONENTS"]}\n'
                 f'Signed-By: {path}\n'
                 'Check-Valid-Until: no\n'
                 'Enabled: no\n')
    return text


def quiet_coredump():
    """guest.py stops the default base's crash reporter before packages move; Debian has none.
    fs.suid_dumpable is set to 0 all the same, so no restart of systemd-sysctl during the sync
    can make an unsafe pair with a pipe handler."""
    guest.SUID_DUMPABLE.write_text('0\n')


def enforce(step='enforce'):
    guest_enforce(step)
    for leftover in CLOUD_LEFTOVERS:
        if leftover.exists() or leftover.is_symlink():
            leftover.unlink()
    for folder in REFUSED_LEFTOVERS:
        if not folder.exists():
            continue
        owned = subprocess.run(['dpkg-query', '-S', str(folder)], capture_output=True).returncode == 0
        if owned:
            guest.fail(f'{folder} is owned by an installed package; it is not a leftover')
        shutil.rmtree(folder)
        guest.say(f'removed {folder}, left by a purged package')


def seal():
    values = guest.archive()
    # guest.seal writes the shipped entry where SOURCES points and drops the indexes.
    guest.SOURCES = SHIPPED
    guest_seal()
    STEP_SOURCES.unlink(missing_ok=True)
    for path in STEP_KEYRINGS:
        path.unlink(missing_ok=True)
    try:
        STEP_KEYRINGS[0].parent.rmdir()
    except OSError:
        pass
    names = guest.refused()
    guest.PREFERENCES.write_text(
        '# Packages of Debian that the WayLinux preview does not ship: cloud provisioning,\n'
        '# automatic updaters, store tooling, usage statistics, the distribution\'s\n'
        '# metapackages, and, for a hardened preview, the remote-login daemon, tracing and BPF\n'
        '# tools and the binary tools (image/packages/debian/refused.list in the WayLinux\n'
        '# repository). Distribution kernels and boot loaders signed for Secure Boot are\n'
        '# refused by way-boot.pref.\n'
        '# Refused from every source, so that no installation brings one back.\n'
        f'Package: {" ".join(names)}\n'
        'Pin: version *\n'
        'Pin-Priority: -1\n')
    record = Path('/etc/way/archive-snapshot')
    url, suites = archives(values)[1]
    record.write_text(record.read_text() + f'security_url={url}\nsecurity_suites={suites}\n')
    guest.say(f'sealed for the Debian base: {SHIPPED} disabled, the step\'s sources and keyrings removed')


guest_enforce, guest_seal = guest.enforce, guest.seal
guest.sources_check = sources_check
guest.snapshot_lists = snapshot_lists
guest.index_check = index_check
guest.sources_text = sources_text
guest.quiet_coredump = quiet_coredump
guest.enforce = enforce


def main():
    guest.guard()
    if len(sys.argv) >= 2 and sys.argv[1] == 'sync':
        guest.sync(sys.argv[2:])
    elif sys.argv[1:] == ['enforce']:
        enforce()
    elif sys.argv[1:] == ['seal']:
        seal()
    else:
        guest.fail('usage: debian.py sync [package ...] | enforce | seal')


if __name__ == '__main__':
    main()
