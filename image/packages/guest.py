#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""GUEST ONLY. The image builder's package step: the root's exact package list from the
archive snapshot, then the image's sealed package configuration.

    python3 -I packages/guest.py sync [package ...]   install the list (and the named build
                                                      tools) from the snapshot, every installed
                                                      package at the snapshot's version
    python3 -I packages/guest.py enforce              purge what the list does not name; the
                                                      installed set must equal the list
    python3 -I packages/guest.py seal                 enforce again, then ship the archive entry
                                                      disabled, refuse the refused packages, drop
                                                      the indexes and record what was installed

The kind of image (standard or uefi) is the payload's packages/kind; the snapshot is
packages/archive.env, both written by image/build.sh. tools/instance/guest/apt-snapshot.sh
has made the snapshot the guest's only package source before sync runs.
"""
import fnmatch
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

PAYLOAD = Path('/way/payload')
HERE = PAYLOAD / 'packages'
# Where this project's own packages (own.list) are, as <name>.deb: staged on the payload by
# image/brand-stage.sh on the default base; a base's own step may set another folder.
OWN_DEBS = PAYLOAD / 'brand'
RESULTS = Path(os.environ.get('WAY_RESULTS', '/way/results'))
LISTS = Path('/var/lib/apt/lists')
SOURCES = Path('/etc/apt/sources.list.d/ubuntu.sources')
PREFERENCES = Path('/etc/apt/preferences.d/waylinux-refused.pref')
BUILDER_CONF = Path('/etc/apt/apt.conf.d/50way-snapshot')
CNF_METADATA = Path('/var/lib/command-not-found/commands.db.metadata')
NAME = re.compile(r'[a-z0-9][a-z0-9+.-]+')
KINDS = ('standard', 'uefi')
APT = ['apt-get', '-y', '-o', 'Dpkg::Options::=--force-confdef',
       '-o', 'Dpkg::Options::=--force-confold']
# Accounts and groups that only the purged packages used (their maintainer scripts leave
# them behind); and what cloud provisioning leaves outside its packages.
LEFTOVER_USERS = ('landscape', 'snap_daemon', 'snapd-range-524288-root')
LEFTOVER_GROUPS = ('landscape', 'lxd', 'snap_daemon', 'snapd-range-524288-root')
NETPLAN_CLOUD = Path('/etc/netplan/50-cloud-init.yaml')
NETPLAN_OWN = Path('/etc/netplan/50-way-network.yaml')
# The builder instance's own network (tools/instance/seed/network-config), kept as it was.
NETPLAN = '''# The wired network of this image: an address by DHCP on any ethernet card,
# without waiting for one at boot.
network:
  version: 2
  ethernets:
    uplink:
      match:
        name: "en*"
      dhcp4: true
      optional: true
'''


def fail(message):
    print(f'WAY-PACKAGES FAILED {message}', flush=True)
    sys.exit(1)


def say(message):
    print(f'WAY-PACKAGES {message}', flush=True)


def guard():
    root = subprocess.run(['findmnt', '-n', '-o', 'SOURCE', '/'], capture_output=True, text=True)
    # The builder's own root, or (the Debian base's fresh root, unit B3b) the root partition of the
    # runner's target drive, in which the builder runs this step through chroot.
    roots = {'/dev/vda1'}
    target = Path('/dev/disk/by-id/virtio-way-target-part1')
    if target.exists():
        roots.add(os.path.realpath(target))
    if (os.getuid() != 0 or Path.cwd() != PAYLOAD or
            'way.payload' not in Path('/proc/cmdline').read_text() or
            root.stdout.strip() not in roots):
        print('WAY-PACKAGES FAILED refusing to change packages outside the builder guest')
        sys.exit(2)


def entries(path):
    rows = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            rows.append(line.split())
    return rows


def kind():
    value = (HERE / 'kind').read_text().strip()
    if value not in KINDS:
        fail(f'unknown image kind {value!r}')
    return value


def listed(image_kind):
    names = set()
    for row in entries(HERE / 'preview.list'):
        if not NAME.fullmatch(row[0]) or len(row) > 2 or (len(row) == 2 and row[1] not in KINDS):
            fail(f'malformed preview.list line {" ".join(row)!r}')
        if row[0] in names:
            fail(f'{row[0]} is listed twice')
        if len(row) == 1 or row[1] == image_kind:
            names.add(row[0])
    return names


def refused():
    rows = entries(HERE / 'refused.list')
    for row in rows:
        if len(row) != 3 or row[2] not in ('refused', 'way-brand'):
            fail(f'malformed refused.list line {" ".join(row)!r}')
    return [row[0] for row in rows if row[2] == 'refused']


def held_globs():
    return [row[0] for row in entries(HERE / 'held.list')]


def own():
    """This project's packages (own.list) -> the version of the staged brand/<name>.deb
    (image/brand-stage.sh). They are installed with the list, from those files."""
    versions = {}
    for row in entries(HERE / 'own.list'):
        name, deb = row[0], OWN_DEBS / f'{row[0]}.deb'
        if len(row) != 1 or not NAME.fullmatch(name) or not deb.is_file():
            fail(f'own package {" ".join(row)!r} is not staged as brand/{row[0]}.deb')
        fields = dict(line.split(': ', 1) for line in
                      output(['dpkg-deb', '-f', str(deb), 'Package', 'Version']).splitlines())
        if fields.get('Package') != name or not fields.get('Version'):
            fail(f'brand/{name}.deb is not the package {name}')
        versions[name] = fields['Version']
    return versions


def matches(name, globs):
    return any(fnmatch.fnmatchcase(name, glob) for glob in globs)


def archive():
    values = {}
    for line in (HERE / 'archive.env').read_text().splitlines():
        key, _, value = line.partition('=')
        values[key] = value.strip('"')
    if not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', values.get('WL_ARCHIVE_SNAPSHOT', '')):
        fail('archive.env names no snapshot')
    return values


def environment():
    epoch = (PAYLOAD / 'kernel/source-date-epoch').read_text().strip()
    if not epoch.isdigit():
        fail('invalid source date epoch')
    # The build's one clock: package scripts that stamp accounts, initrds or caches with
    # the time use it, so two builds do not differ by the day they ran.
    return dict(os.environ, DEBIAN_FRONTEND='noninteractive', SOURCE_DATE_EPOCH=epoch,
                LC_ALL='C.UTF-8', APT_LISTCHANGES_FRONTEND='none')


def index_check(step):
    """The package indexes in use are the proven ones; a base whose indexes are pinned checks so
    (packages/debian.py). The default base's snapshot has no pins of its indexes."""


def transaction(command):
    """Every apt-get, apt-mark or dpkg command of the step (a simulation too: its answer decides
    what moves) runs only after the indexes have been checked; apt-get clean reads none."""
    if command[0] in ('apt-get', 'apt-mark', 'dpkg') and command[:2] != ['apt-get', 'clean']:
        index_check('-'.join(word for word in command[:2] if NAME.fullmatch(word)) or command[0])


def run(command, log, check=True):
    transaction(command)
    with (RESULTS / log).open('a') as output:
        output.write('$ ' + ' '.join(command) + '\n')
        output.flush()
        done = subprocess.run(command, stdout=output, stderr=subprocess.STDOUT, env=environment())
    if check and done.returncode:
        tail = (RESULTS / log).read_text(errors='replace').splitlines()[-25:]
        print('\n'.join(tail))
        fail(f'{command[0]} {command[1] if len(command) > 1 else ""} exited {done.returncode} '
             f'(see {log})')
    return done.returncode


def output(command):
    transaction(command)
    return subprocess.run(command, capture_output=True, text=True, check=True,
                          env=environment()).stdout


def installed():
    """Package name -> (two-letter status, version), for every package dpkg knows."""
    found = {}
    for line in output(['dpkg-query', '-W', '-f', '${db:Status-Abbrev}\t${Package}\t${Version}\n']).splitlines():
        status, name, version = line.split('\t')
        found[name] = (status.strip(), version)
    return found


def present(packages):
    # Wanted install or hold, and installed.
    return {name for name, (status, _) in packages.items() if status in ('ii', 'hi')}


def snapshot_lists(values):
    """The index files apt fetched, all of which must come from the snapshot."""
    url = values['WL_ARCHIVE_URL'].rstrip('/') + '/' + values['WL_ARCHIVE_SNAPSHOT']
    prefix = re.sub(r'^https?://', '', url).replace('/', '_') + '_'
    files = sorted(path for path in LISTS.iterdir() if path.is_file() and
                   path.name not in ('lock',) and not path.name.startswith('auxfiles'))
    strangers = [path.name for path in files if not path.name.startswith(prefix)]
    if strangers:
        fail(f'package indexes from another source than the snapshot: {strangers[:3]}')
    if not any(path.name.endswith('InRelease') for path in files):
        fail('no signed snapshot index (InRelease) was fetched')
    return files


def snapshot_versions(values):
    index_check('versions')
    versions = set()
    for path in snapshot_lists(values):
        if '_Packages' not in path.name:
            continue
        text = output(['/usr/lib/apt/apt-helper', 'cat-file', str(path)])
        name = None
        for line in text.splitlines():
            if line.startswith('Package: '):
                name = line[9:].strip()
            elif line.startswith('Version: ') and name:
                versions.add((name, line[9:].strip()))
    if not versions:
        fail('the snapshot indexes list no package')
    return versions


def sources_check(values):
    """The guest's only source is the snapshot (tools/instance/guest/apt-snapshot.sh)."""
    legacy = Path('/etc/apt/sources.list')
    active = [line for line in (legacy.read_text() if legacy.exists() else '').splitlines()
              if line.strip() and not line.lstrip().startswith('#')]
    others = sorted(path.name for path in SOURCES.parent.iterdir() if path != SOURCES)
    text = SOURCES.read_text() if SOURCES.exists() else ''
    url = values['WL_ARCHIVE_URL'].rstrip('/') + '/' + values['WL_ARCHIVE_SNAPSHOT'] + '/'
    if active or others or f'URIs: {url}' not in text or 'Enabled: no' in text:
        fail('the archive snapshot is not the only package source (run apt-snapshot.sh first)')


SUID_DUMPABLE = Path('/proc/sys/fs/suid_dumpable')


def quiet_coredump():
    """The base's apport.service runs with fs.suid_dumpable=2 and a pipe as core_pattern. When
    an upgrade below makes dpkg's procps trigger restart systemd-sysctl, that writes
    core_pattern=core under suid_dumpable=2 and the kernel warns at priority 4 (the boot of the
    desktop layer showed it: tools/kernel-log.allow, desktop-layer-sysctl-restart). apport is
    purged by enforce anyway; set suid_dumpable to 0 first, so neither its stop nor a restart
    of systemd-sysctl makes an unsafe pair."""
    SUID_DUMPABLE.write_text('0\n')
    run(['systemctl', 'stop', 'apport.service'], 'packages-sync.log', check=False)
    # apport's stop may restore a value of its own; 0 again before any package moves.
    SUID_DUMPABLE.write_text('0\n')


APPARMOR = Path('/etc/apparmor.d')
APPARMOR_LOADED = Path('/sys/kernel/security/apparmor/profiles')
APPARMOR_PARSER = 'apparmor_parser'


def apparmor_shipped():
    """Ask this base's loader for the names in its profile directory. The parser's names
    mode uses its normal directory and disable rules without loading policy into the kernel."""
    if not APPARMOR.is_dir():
        fail(f'no AppArmor profile directory: {APPARMOR}')
    done = subprocess.run([APPARMOR_PARSER, '-N', str(APPARMOR)], capture_output=True, text=True)
    if done.returncode:
        reason = (done.stderr.strip().splitlines() or [f'exit status {done.returncode}'])[-1]
        fail(f'the AppArmor loader cannot list shipped profiles: {reason[:200]}')
    names = set()
    for line in done.stdout.splitlines():
        name = line.strip()
        if not name:
            continue
        # Parser 5 prints a namespaced profile as :namespace://name; the kernel's
        # profile list prints the same name as :namespace:name.
        if name.startswith(':'):
            namespace, separator, profile = name[1:].partition('://')
            if separator and namespace:
                name = f':{namespace}:{profile}'
        names.add(name)
    return names


def apparmor_check(step):
    """After the package transactions of a step: every AppArmor profile the root ships and has not
    disabled is loaded in the kernel (its own list). Both lists go into the build's results."""
    if not APPARMOR_LOADED.is_file():
        fail(f'AppArmor is not enabled in the builder guest ({APPARMOR_LOADED}): no profile can be checked')
    loaded = {line.rpartition(' (')[0] or line for line in APPARMOR_LOADED.read_text().splitlines() if line}
    shipped = apparmor_shipped()
    (RESULTS / f'apparmor-{step}-shipped.txt').write_text(
        ''.join(f'{name}\n' for name in sorted(shipped)))
    (RESULTS / f'apparmor-{step}-loaded.txt').write_text(''.join(f'{name}\n' for name in sorted(loaded)))
    missing = sorted(name for name in shipped if name not in loaded)
    if missing:
        fail(f'{len(missing)} AppArmor profiles shipped and not loaded after {step}: '
             + ', '.join(missing))
    # The guest console may have an unfinished control sequence before this check.
    print(flush=True)
    say(f'apparmor {step}: {len(shipped)} profiles shipped, every one loaded ({len(loaded)} in the kernel)')


def sync(extra):
    values = archive()
    sources_check(values)
    quiet_coredump()
    for name in extra:
        if not NAME.fullmatch(name):
            fail(f'invalid build tool name {name!r}')
    want = listed(kind())
    packages = installed()
    held = sorted(name for name in present(packages) if matches(name, held_globs()))
    if held:
        run(['apt-mark', 'hold'] + held, 'packages-sync.log')
    targets = sorted((want | set(extra)) - set(held))
    # One solver run for the list and this project's own packages (from their staged files):
    # waylinux-brand provides and replaces the distributor's artwork, which enforce then purges.
    debs = [str(OWN_DEBS / f'{name}.deb') for name in sorted(own())]
    run(APT + ['install', '--no-install-recommends'] + targets + debs, 'packages-sync.log')
    # Packages of the base that the list also names are brought to the snapshot's version
    # by the install above; the rest of the base is purged by enforce, or held.
    run(APT + ['dist-upgrade', '--no-install-recommends'], 'packages-sync.log')
    if held:
        # The holds only kept the upgrade above off the kernels and the boot chain; the
        # Secure Boot builder's own installation runs after this as it always did.
        run(['apt-mark', 'unhold'] + held, 'packages-sync.log')
    apparmor_check('sync')
    say(f'synced snapshot={values["WL_ARCHIVE_SNAPSHOT"]} installed={len(present(installed()))} '
        f'held={len(held)}')


def report(want, have):
    missing, extra = sorted(want - have), sorted(have - want)
    lines = [f'missing {name}' for name in missing] + [f'extra {name}' for name in extra]
    (RESULTS / 'packages-diff.txt').write_text(''.join(line + '\n' for line in lines))
    packages = installed()
    (RESULTS / 'packages-installed.tsv').write_text(''.join(
        f'{name}\t{version}\t{status}\n' for name, (status, version) in sorted(packages.items())))
    for line in lines[:60]:
        say(line)
    return missing, extra


def enforce(step='enforce'):
    values = archive()
    image_kind = kind()
    ours = own()
    want = listed(image_kind) | set(ours)
    for name in want:
        if matches(name, refused()):
            fail(f'{name} is both listed and refused')
    packages = installed()
    have = present(packages)
    missing = want - have
    if missing:
        report(want, have)
        fail(f'{len(missing)} listed packages are not installed (packages-diff.txt)')
    purge = sorted(set(packages) - want)
    if purge:
        simulated = output(['apt-get', '-s', 'purge'] + [name for name in purge if name in have])
        (RESULTS / 'packages-purge-plan.log').write_text(simulated)
        taken = set(re.findall(r'^(?:Purg|Remv) (\S+)', simulated, re.M))
        if taken & want:
            # The solver's own reason, for the list's next iteration: what each listed package
            # the purge would take depends on, and which of those the purge removes.
            fields = output(['dpkg-query', '-W', '-f',
                             '${Package}: Depends: ${Depends}; Pre-Depends: ${Pre-Depends}\n']
                            + sorted(taken & want))
            gone = sorted(taken - want)
            (RESULTS / 'packages-purge-plan.log').write_text(
                simulated + '\n# listed packages the purge would take, and their fields:\n' + fields +
                '# unlisted packages it removes: ' + ' '.join(gone) + '\n')
            for line in fields.splitlines():
                say(f'needs: {line}')
            fail('purging the unlisted packages would remove listed ones: '
                 + ' '.join(sorted(taken & want)[:20]) + ' (packages-purge-plan.log)')
        run(['apt-mark', 'manual'] + sorted(want), 'packages-enforce.log')
        gone = [name for name in purge if name in have]
        if gone:
            run(APT + ['purge'] + gone, 'packages-enforce.log')
        rest = sorted(set(installed()) - want)
        if rest:
            # Configuration left by packages removed earlier (status rc).
            run(['dpkg', '--purge'] + rest, 'packages-enforce.log')
    for command, database, names in (('userdel', 'passwd', LEFTOVER_USERS),
                                     ('groupdel', 'group', LEFTOVER_GROUPS)):
        for name in names:
            if subprocess.run(['getent', database, name], capture_output=True).returncode == 0:
                status = run([command, name], 'packages-enforce.log', check=False)
                say(f'{command} {name} exit={status}')
    if NETPLAN_CLOUD.exists():
        NETPLAN_OWN.write_text(NETPLAN)
        NETPLAN_OWN.chmod(0o600)
        NETPLAN_CLOUD.unlink()
    # The cloud image's own sysctl file (IPv6 temporary addresses off) is not a package's;
    # the image keeps the distribution's default from procps instead.
    for leftover in (Path('/etc/cloud'), Path('/etc/sysctl.d/99-cloudimg-ipv6.conf')):
        if leftover.exists():
            run(['rm', '-rf', '--one-file-system', str(leftover)], 'packages-enforce.log')
    # The message-of-the-day parts of the refused services (image/brand-check.py, services):
    # landscape-common's maintainer scripts make 50-landscape-sysinfo (no package owns it), and
    # base-files' 50-motd-news fetches the distributor's news, whose configuration
    # (motd-news-config) is refused and whose timer the builder masks. dpkg leaves a conffile
    # the administrator deleted deleted on an upgrade only while the new package does not change
    # it; what keeps these out of the image is that enforce deletes them after every sync, and
    # the strict brand check (services group) fails a built image that has one.
    for leftover in (Path('/etc/update-motd.d/50-landscape-sysinfo'), Path('/etc/update-motd.d/50-motd-news')):
        if leftover.exists() or leftover.is_symlink():
            leftover.unlink()
    verify(values, image_kind, want, ours)
    apparmor_check(step)


def verify(values, image_kind, want, ours):
    packages = installed()
    have = present(packages)
    odd = sorted(f'{name}={status}' for name, (status, _) in packages.items()
                 if status not in ('ii', 'hi'))
    if odd:
        fail(f'packages in an unfinished state: {odd[:10]}')
    missing, extra = report(want, have)
    if missing or extra:
        fail(f'installed packages differ from preview.list ({image_kind}): '
             f'{len(missing)} missing, {len(extra)} extra (packages-diff.txt)')
    held = held_globs()
    index = snapshot_versions(values)
    stray = sorted(f'{name}={version}' for name, (_, version) in packages.items()
                   if not matches(name, held) and name not in ours and (name, version) not in index)
    if stray:
        (RESULTS / 'packages-not-in-snapshot.txt').write_text('\n'.join(stray) + '\n')
        fail(f'{len(stray)} installed versions are not in the snapshot: {stray[:5]}')
    # This project's packages are at the version of the files staged for this build.
    unstaged = sorted(f'{name}={packages[name][1]}' for name in ours if packages[name][1] != ours[name])
    if unstaged:
        fail(f'own packages at another version than staged: {unstaged}')
    # Every listed package is at the snapshot's candidate: installing them again changes
    # nothing. (The held boot chain is the base disk's; the own packages have no archive.)
    pending = output(['apt-get', '-s', 'install', '--no-install-recommends'] +
                     sorted(name for name in want if not matches(name, held) and name not in ours))
    moves = re.findall(r'^(?:Inst|Remv|Purg) (\S+)', pending, re.M)
    if moves:
        fail(f'packages differ from the snapshot\'s candidates: {moves[:10]}')
    run(['apt-get', 'check'], 'packages-enforce.log')
    say(f'enforced kind={image_kind} packages={len(have)} '
        f'held={sum(1 for name in have if matches(name, held))}')


LEGACY_SOURCES_TEXT = '# The package sources of this image are in /etc/apt/sources.list.d/ (disabled).\n'


def sources_text(values):
    """The archive entry the image ships: the snapshot, disabled (image/brand-check.py's
    archive-source rule reads it so; tests/way-packages/selftest.py checks that it does)."""
    url = values['WL_ARCHIVE_URL'].rstrip('/') + '/' + values['WL_ARCHIVE_SNAPSHOT'] + '/'
    return ('# The packages of this image are Ubuntu packages, unmodified, installed from the\n'
            f'# distributor\'s archive snapshot {values["WL_ARCHIVE_SNAPSHOT"]} (snapshot.ubuntu.com).\n'
            '# This entry is disabled: WayLinux has no package updates yet, and packages from\n'
            '# the distributor\'s archive would replace WayLinux files and bring back what the\n'
            '# image leaves out (see /etc/apt/preferences.d/waylinux-refused.pref).\n'
            'Types: deb\n'
            f'URIs: {url}\n'
            f'Suites: {values["WL_ARCHIVE_SUITES"]}\n'
            f'Components: {values["WL_ARCHIVE_COMPONENTS"]}\n'
            'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n'
            'Check-Valid-Until: no\n'
            'Enabled: no\n')


def seal():
    values = archive()
    image_kind = kind()
    enforce('seal-enforce')
    held = sorted(name for name, (status, _) in installed().items() if status == 'hi')
    if held:
        # The image keeps plain selections (unit way-previewkernel decides what refuses
        # a distribution kernel).
        run(['apt-mark', 'unhold'] + held, 'packages-seal.log')
    inrelease = []
    index_check('seal')
    for path in snapshot_lists(values):
        if path.name.endswith('InRelease'):
            inrelease.append(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}')
    url = values['WL_ARCHIVE_URL'].rstrip('/') + '/' + values['WL_ARCHIVE_SNAPSHOT'] + '/'
    SOURCES.write_text(sources_text(values))
    Path('/etc/apt/sources.list').write_text(LEGACY_SOURCES_TEXT)
    names = refused()
    PREFERENCES.write_text(
        '# Packages the WayLinux preview does not ship: commercial-service clients and\n'
        '# their notices, update and release-upgrade notifiers, crash reporting, store and\n'
        '# container tooling, cloud provisioning, the distributor\'s metapackages, artwork\n'
        '# and trade dress (replaced by waylinux-brand), and, for a hardened preview, the\n'
        '# remote-login daemon, tracing and BPF tools and the binary tools\n'
        '# (image/packages/refused.list in the WayLinux repository). Distribution kernels\n'
        '# and the distributor\'s boot loaders are refused by way-boot.pref.\n'
        '# Refused from every source, so that no installation brings one back.\n'
        f'Package: {" ".join(names)}\n'
        'Pin: version *\n'
        'Pin-Priority: -1\n')
    BUILDER_CONF.unlink(missing_ok=True)
    for path in LISTS.iterdir():
        if path.is_file() and path.name != 'lock':
            path.unlink()
    # command-not-found keeps the stat data (inode numbers among it) of the index files it read,
    # to know when to read them again. Those files are gone now, and their inode numbers differ
    # from build to build: the stack's two standard builds differed in this file alone
    # (Part 2, b1 and b2). Its database (commands.db) stays; without the metadata it is read
    # again the next time package lists are fetched.
    CNF_METADATA.unlink(missing_ok=True)
    run(['apt-get', 'clean'], 'packages-seal.log')
    packages = installed()
    Path('/etc/way/distribution-packages').write_text(''.join(
        f'{name}\t{version}\n' for name, (_, version) in sorted(packages.items())))
    # The source-and-notices step reads this: the snapshot, its signed indexes, and which
    # installed packages are this project's own (their source is this repository).
    Path('/etc/way/archive-snapshot').write_text(
        f'snapshot={values["WL_ARCHIVE_SNAPSHOT"]}\nurl={url}\n'
        f'suites={values["WL_ARCHIVE_SUITES"]}\ncomponents={values["WL_ARCHIVE_COMPONENTS"]}\n'
        f'kind={image_kind}\npackages={len(packages)}\n'
        + ''.join(f'own={name}={version}\n' for name, version in sorted(own().items()))
        + ''.join(line + '\n' for line in inrelease))
    apparmor_check('seal')
    say(f'sealed kind={image_kind} snapshot={values["WL_ARCHIVE_SNAPSHOT"]} packages={len(packages)}')


def main():
    guard()
    if len(sys.argv) >= 2 and sys.argv[1] == 'sync':
        sync(sys.argv[2:])
    elif sys.argv[1:] == ['enforce']:
        enforce()
    elif sys.argv[1:] == ['seal']:
        seal()
    else:
        fail('usage: guest.py sync [package ...] | enforce | seal')


if __name__ == '__main__':
    main()
