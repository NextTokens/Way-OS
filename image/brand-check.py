#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build-time brand check of a BUILT image: the distributor's marks must not be shown.

    brand-check.py --base ubuntu|debian [--builder | --enforce G,.. --report G,..] [--json OUT] DISK

DISK is the raw canonical disk the builders make, or a qcow2 (converted to a private raw copy
under local/ first). It is read through the project's unprivileged readers only: the root and
boot filesystems with tools/release/ext4.py, the EFI partition with mtools. Nothing is mounted
and no name from the image becomes a host path.

Every ending of the check is its verdict, by four rules. (A) Every signal whose default would end
it ends it through the verdict (the signals not taken are named where they are taken). (B) Every
host tool it starts (qemu-img to convert a qcow2, mdir and mtype to read the EFI partition) runs
in a session of its own under a time limit, a bound on what it prints and one on what it writes
(the converter at most the image's stated virtual size, itself at most 64 GiB; mtools nothing),
and on any ending of the run every member of that session is killed and waited for. (C) Nothing
but its verdict lines leaves the check: whatever stops it before a verdict on the disk (a
refusal of its own, a bad argument, a tool that fails, a bound reached, a signal, an exception
nobody foresaw) is `brand-check: FAIL (refused: <reason>)`, a reason of a fixed form that holds
no byte of an argument, a file name or the disk; finding lines are escaped and bounded. (D) The
verdict is computed, then the private scratch folder is removed (a failure to is the verdict),
then the lines are written once: to the output, else to the error stream, else the failing
status alone; never a traceback.

Rules come in groups. A group is enforced once the unit that removes what it finds has landed;
the rules themselves are this check's (the release plan's brand investigation, 5: U8 checks
what U3, U4, U5, U6 and U7 remove). What each group checks today:
  brand     installed artwork packages, the distributor's logo, wallpaper and splash paths, and
            that the WayLinux logo icon is present                   (removed by way-brand, U5)
  dress     installed session, shell-extension and theme packages, their paths
                                                                      (removed by way-brand, U6)
  identity  shown text naming the distributor: os-release (and that ID is ours), lsb-release,
            issue, legal (but its attribution), hostname, motd scripts (not their comments),
            GSettings overrides, dconf keyfiles, GDM greeter defaults, the GRUB defaults and the
            GRUB menuentry/submenu lines on the boot partition, the default Plymouth theme,
            session, autostart and application names, and the .osrel section of every PE file
            on the EFI and boot partitions                            (removed by way-brand, U4)
  services  installed commercial-service clients, notifiers, crash reporting, store, cloud
            provisioning and metapackages, their motd scripts, APT hook and autostart files, and
            an ENABLED archive source in /etc/apt/sources.list or sources.list.d (a one-line
            "deb" entry not commented out, or a deb822 stanza without "Enabled: no"); the
            study ships the entry disabled                         (removed by way-previewroot, U3)
  boot      installed distribution kernel, shim and signed-GRUB packages, /EFI/ubuntu and the
            distribution's kernels and initrds on the boot partition
                                                                 (removed by way-previewkernel, U7)
Checked elsewhere on the same built image, by the image builders: which kernels and loaders can
boot it, whatever their names, and that no distribution kernel or distributor loader package is
installed (tools/preview-kernels.py); every installed package and program file, and the archive
entry (image/packages/check.py). The distributor's names in screenshots are the walks' (U11).
Not checked anywhere yet: an EFI binary signed with a key that is not ours. Not opened at all: compiled
resources (GResource bundles, icon caches, message catalogs; compiled GSettings schemas and dconf
databases only by the Debian profile's settings rule, below) and GRUB or Plymouth theme folders;
the packages that put the distributor's marks into such files are deny-listed instead, so their carrier cannot be installed without a finding.

Enforced groups fail the check (exit 1) on any finding; reported groups are printed only.

Rules are per base, chosen by --base with the tree's selector values (as image/packages/check.py
--base debian is): ubuntu (the default, the earlier base) or debian. The Debian profile:
  - the groups above with Debian's names beside the earlier base's (shown names, packages,
    paths: desktop-base's artwork folders and Debian's logos, the loader's folder /EFI/debian and
    the base's kernels and initrds in /boot);
  - the identity files of the Debian packages (os-release, issue, issue.net, motd with its
    attribution lines, dpkg's vendor record), no compound of the base's name in them (Debian's
    trademark policy: the word on its own), and every path waylinux-base-files diverts diverted
    by it (/var/lib/dpkg/diversions);
  - POSITIVE rules, because Debian's artwork sits behind paths that do not say its name: dpkg's
    vendor (origins/default) is the brand's, with Parent: Debian; the vendor-logos alternative
    is registered and points at the brand's folder; no alternative's record or link names a
    path of the denied paths; the effective background, lock-screen and login-logo
    settings name the brand's files, and the background is drawn (picture-options is not
    'none'), each in the order GLib and dconf apply them (the profile's databases first, then
    the schema defaults with their overrides), judged twice as said below;
  - the loader's menu where the disk has it: the boot partition when the disk has one, else
    /boot in the root file system (the Debian disk today).
  The settings are judged twice: as GNOME reads them now (the compiled schemas,
  gschemas.compiled, and the compiled dconf databases a profile names; the login screen's
  database, which gdm3 makes again at every start, by the folder it is made from), and as the
  sources give them (what the next compile makes). The compiled files are read by this check's
  own GVDB reader, which looks up only the keys it needs, as GLib does (by their hash and
  bucket), and never expands the others: little-endian version 0 only, every pointer inside
  the file, at most 16 MiB, 200,000 items a table, a parent chain of at most 64 steps, at most 100,000 items and steps looked at for one key, a value in at most 64
  nested variants. A file outside these bounds is a finding, in one line.
Limits (the walk of a built image looks at the screens themselves, and must): this check does not
look at a picture's content (the base's artwork copied under one of the brand's paths, or a
loader background under /boot/grub, passes it); of compiled resources it reads only the settings;
an existing user's account picture (AccountsService, ~/.face) is outside it, only the new-user
template /etc/skel/.face* is checked; the Debian profile's deny rules for every wallpaper folder
and every Plymouth theme are broader than their purpose (they refuse artwork that is not the
base's too) until the slice that adds the brand's own splash narrows them.
A disk whose layout is not the chosen base's is not judged: on a disk in the Debian base's layout
(no boot partition) without --base debian the check says so, names the option and exits 3, never
0 (its JSON says "verdict": "not-run"). --base debian reads a disk of either layout.
The default enforces every group: what a published preview needs, and what the image builders run
since the preview stack (all five groups landed). A finding names its group, rule and path.

A package that matches a rule but must stay is an exact exception (KEPT): one name, the kept
package that depends on it, and why it shows nothing to a person by itself. It is printed as kept,
not as a finding, and only while that dependent is installed; no pattern is widened for it.
"""
import signal
import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img
import toolroot_select  # noqa: E402  the tool root's mtools, by path

# Rule A: every signal whose default would end the check ends it through its verdict instead
# (taken by the module's first lines, when the check runs as a program; until main() runs, one is
# only recorded). Outside: the interpreter's own start-up before the first line runs.
# Not taken: SIGKILL and SIGSTOP (they cannot be caught); those whose default is to be ignored or
# to stop (SIGCHLD, SIGURG, SIGWINCH, SIGCONT, SIGTSTP, SIGTTIN, SIGTTOU); SIGPIPE, which the
# interpreter ignores (a closed output is an error of the write, which main() handles); the
# faults SIGSEGV, SIGBUS, SIGFPE and SIGILL (a handler that returns from a real fault re-runs the
# faulting instruction for ever; their default ends the process, under the caller's core
# limit); and the real-time numbers the C library keeps for itself (it refuses them).
GUARD = {'on': False, 'pending': 0}
NOT_TAKEN = {signal.SIGKILL, signal.SIGSTOP, signal.SIGCHLD, signal.SIGURG, signal.SIGWINCH,
             signal.SIGCONT, signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU, signal.SIGPIPE,
             signal.SIGSEGV, signal.SIGBUS, signal.SIGFPE, signal.SIGILL}


class Signalled(Exception):
    """A signal ended the check (its number; its name is the reason)."""

    def __init__(self, number):
        super().__init__(number)
        self.number = number


def signal_name(number):
    if signal.SIGRTMIN < number < signal.SIGRTMAX:
        return f'SIGRTMIN+{number - signal.SIGRTMIN}'
    try:
        return signal.Signals(number).name
    except ValueError:
        return str(number)


def on_signal(number, _frame):
    if GUARD['on']:
        raise Signalled(number)
    GUARD['pending'] = GUARD['pending'] or number


def take_signals():
    """Every signal number but NOT_TAKEN handled by on_signal; the numbers taken."""
    taken = []
    for number in range(1, signal.NSIG):
        if number in NOT_TAKEN:
            continue
        try:
            signal.signal(number, on_signal)
        except (OSError, ValueError, RuntimeError):
            continue
        taken.append(number)
    return taken


if __name__ == '__main__':
    take_signals()

import argparse
import fnmatch
import json
import os
import re
import stat
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools/release'))
sys.path.insert(0, str(ROOT / 'image'))
sys.path.insert(0, str(ROOT / 'brand'))
import ext4  # noqa: E402
from reproducible import partitions  # noqa: E402
import brand as brand_conf  # noqa: E402

GROUPS = ('brand', 'dress', 'identity', 'services', 'boot')
# What --builder enforces: the groups whose units have landed (all five since the preview stack
# assembled way-previewroot and way-previewkernel with the brand); the others would be reported.
LANDED = ('brand', 'dress', 'identity', 'services', 'boot')
# Exact exceptions: name -> (the kept packages that depend on it, why it shows nothing itself).
# Read from the dependency fields of the release image (preview stack, Part 1); each applies
# only while one of those dependents is installed.
KEPT = {
    'libsnapd-glib-2-1': (('libpipewire-0.3-modules', 'libwireplumber-0.5-0'),
                          'a library that talks to a snapd socket; no snapd is installed and it '
                          'ships no shown file'),
    'libwhoopsie0': (('whoopsie-preferences',),
                     'a library of the error tracker; whoopsie, which sends reports, is not installed'),
    'libwhoopsie-preferences0': (('gnome-control-center', 'whoopsie-preferences'),
                                 'a library for the error-reporting setting; no shown file'),
    'whoopsie-preferences': (('gnome-control-center',),
                             'a D-Bus service and polkit action for that setting; whether Settings '
                             'shows a row for it is a guest point (the Privacy panel)'),
}
# The distributor's names as a person would read them.
SHOWN = re.compile(r'(?i)ubuntu|canonical|launchpad|snapcraft|landscape\.canonical')
# (group, installed package name pattern)
PACKAGES = [
    ('brand', 'ubuntu-wallpapers*'), ('brand', 'plymouth-theme-ubuntu*'), ('brand', 'ubuntu-settings'),
    ('dress', 'ubuntu-session'), ('dress', 'gnome-shell-ubuntu-extensions'), ('dress', 'yaru-*'),
    ('dress', 'gnome-shell-extension-ubuntu-*'), ('dress', 'gnome-shell-extension-desktop-icons*'),
    ('services', 'ubuntu-pro-client*'), ('services', 'ubuntu-advantage-*'), ('services', 'landscape-*'),
    ('services', 'motd-news-config'), ('services', 'update-notifier*'), ('services', 'update-manager*'),
    ('services', 'python3-update-manager'), ('services', 'ubuntu-release-upgrader*'),
    ('services', 'python3-distupgrade'), ('services', 'unattended-upgrades'), ('services', 'apport*'),
    ('services', 'python3-apport'), ('services', 'python3-problem-report'), ('services', 'libwhoopsie*'),
    ('services', 'whoopsie*'), ('services', 'snapd'), ('services', 'gir1.2-snapd-*'),
    ('services', 'libsnapd-glib*'), ('services', 'lxd-*'), ('services', 'cloud-init*'),
    ('services', 'cloud-initramfs-*'), ('services', 'overlayroot'), ('services', 'ubuntu-minimal'),
    ('services', 'ubuntu-standard'), ('services', 'ubuntu-server'), ('services', 'ubuntu-desktop*'),
    ('services', 'ubuntu-kernel-accessories'), ('services', 'ubuntu-drivers-common'),
]
BOOT_RULES = [
    ('boot', 'linux-image-*'), ('boot', 'linux-modules-*'), ('boot', 'linux-main-modules-*'),
    ('boot', 'linux-headers-*'), ('boot', 'linux-virtual'), ('boot', 'linux-generic*'),
    ('boot', 'shim-signed'), ('boot', 'grub-efi-amd64-signed'), ('boot', 'secureboot-db'),
    ('boot', 'fwupd-signed'),
]
# (group, root path glob); a glob matches names in one directory level, as fnmatch does.
PATHS = [
    ('brand', '/usr/share/pixmaps/ubuntu-logo*'), ('brand', '/usr/share/backgrounds/*ubuntu*'),
    ('brand', '/usr/share/backgrounds/warty-final*'), ('brand', '/usr/share/plymouth/themes/ubuntu-*'),
    ('brand', '/usr/share/plymouth/ubuntu-logo*'),
    ('dress', '/usr/share/gnome-shell/modes/ubuntu*'), ('dress', '/usr/share/wayland-sessions/ubuntu*'),
    ('dress', '/usr/share/xsessions/ubuntu*'), ('dress', '/usr/share/gnome-shell/extensions/ubuntu-*'),
    ('dress', '/usr/share/gnome-shell/extensions/ding@rastersoft.com'),
    ('dress', '/usr/share/gnome-shell/extensions/tiling-assistant@ubuntu.com'),
    ('dress', '/usr/share/themes/Yaru*'), ('dress', '/usr/share/icons/Yaru*'),
    ('dress', '/usr/share/gnome-shell/theme/Yaru*'),
    ('services', '/etc/update-motd.d/50-landscape-sysinfo'), ('services', '/etc/update-motd.d/50-motd-news'),
    ('services', '/etc/update-motd.d/91-contract-ua-esm-status'),
    ('services', '/etc/update-motd.d/91-release-upgrade'), ('services', '/etc/update-motd.d/95-hwe-eol'),
    ('services', '/etc/apt/apt.conf.d/20apt-esm-hook.conf'), ('services', '/usr/bin/snap'),
]
# Where APT reads its archive sources: an enabled entry lets an upgrade bring back what was removed.
SOURCES = ('/etc/apt/sources.list', '/etc/apt/sources.list.d/*.list', '/etc/apt/sources.list.d/*.sources')
# (group, partition, path glob)
BOOT_PATHS = [('boot', 'esp', '/EFI/ubuntu'), ('boot', 'boot', '/vmlinuz-*-generic'),
              ('boot', 'boot', '/initrd.img-*-generic')]
# Shown text files of the root: (group, glob). Each line naming the distributor is a finding,
# except the allowed lines below.
SHOWN_FILES = [
    ('identity', '/usr/lib/os-release'), ('identity', '/etc/os-release'), ('identity', '/etc/lsb-release'),
    ('identity', '/etc/issue'), ('identity', '/etc/issue.net'), ('identity', '/etc/legal'),
    ('identity', '/etc/hostname'), ('identity', '/etc/update-motd.d/*'),
    ('identity', '/usr/share/glib-2.0/schemas/*.gschema.override'),
    ('identity', '/etc/dconf/db/*.d/*'), ('identity', '/usr/share/wayland-sessions/*.desktop'),
    ('identity', '/usr/share/xsessions/*.desktop'), ('identity', '/usr/share/applications/*.desktop'),
    ('identity', '/etc/xdg/autostart/*.desktop'), ('identity', '/etc/default/grub'),
    ('identity', '/etc/default/grub.d/*'), ('identity', '/usr/share/plymouth/themes/default.plymouth'),
    ('identity', '/etc/alternatives/default.plymouth'), ('identity', '/etc/gdm3/greeter.dconf-defaults'),
]
# Shown files that leave with another group's packages are that group's findings.
FILE_GROUPS = [
    ('/etc/update-motd.d/50-landscape-sysinfo', 'services'), ('/etc/update-motd.d/50-motd-news', 'services'),
    ('/etc/update-motd.d/91-*', 'services'), ('/etc/update-motd.d/95-hwe-eol', 'services'),
    ('/etc/xdg/autostart/ubuntu-advantage-*', 'services'), ('/etc/xdg/autostart/update-notifier*', 'services'),
    ('/etc/xdg/autostart/apport*', 'services'), ('/usr/share/applications/snap-*', 'services'),
    ('/usr/share/applications/update-manager*', 'services'), ('/usr/share/applications/software-properties-*', 'services'),
    ('/usr/share/glib-2.0/schemas/*ubuntu-settings*', 'brand'),
    ('/usr/share/glib-2.0/schemas/*ubuntu-dock*', 'dress'), ('/usr/share/wayland-sessions/ubuntu*', 'dress'),
    ('/usr/share/xsessions/ubuntu*', 'dress'), ('/usr/share/applications/gnome-ubuntu-panel.desktop', 'dress'),
]
# The message of the day is what `run-parts --lsbsysinit /etc/update-motd.d` runs (pam_motd):
# only names of one of its three forms (run-parts(8)). Others are never run, so never shown: the
# distributor's scripts that waylinux-base-files diverts aside as *.distrib among them.
MOTD_RUN = re.compile(r'^[a-z0-9]+$|^_?([a-z0-9_.]+-)+[a-z0-9]+$|^[a-zA-Z0-9_-]+$')
# Lines of these files that are read, not all lines: a .desktop file shows its names only.
SHOWN_LINES = {'.desktop': re.compile(r'^(Name|GenericName|Comment|X-GNOME-FullName)(\[[^]]*\])?=')}
# Factual attribution allowed in shown files (investigation 4.4).
# In every copy of os-release (the files and a unified kernel image's .osrel): read by tools,
# never shown.
OS_RELEASE_ALLOWED = re.compile(r'^(ID_LIKE|UBUNTU_CODENAME)=')
# A boot loader's own .osrel (the project-signed systemd-boot on the EFI partition) names the
# loader and its package version, which carries the distributor's name as a version string
# (259.9-0ubuntu0.1): factual attribution, as the release plan's allow list has version strings.
# Exactly these two lines, with one Debian version token and nothing else.
LOADER_VERSION = re.compile(r'^(NAME="systemd-boot |VERSION=")[0-9][0-9A-Za-z.+~]*-[0-9A-Za-z.+~]+"$')

# The Debian base's profile (--base debian): Debian's names beside the earlier base's, which no
# image may show either. Debian 13's look: desktop-base (its theme is "ceratopsian").
DEBIAN_SHOWN = re.compile(SHOWN.pattern + r'|debian|trixie|ceratopsian')
DEBIAN_PACKAGES = PACKAGES + [
    ('brand', 'desktop-base'), ('brand', 'plymouth-themes'), ('brand', 'plymouth-theme-*'),
    ('services', 'reportbug'), ('services', 'python3-reportbug'), ('services', 'popularity-contest'),
    ('services', 'debian-reference*'),
]
# What desktop-base 13.0.4 installs outside the folders of other packages (its file list, read
# on the Debian desktop), and Debian's logos by name wherever they are.
DEBIAN_PATHS = PATHS + [
    ('brand', '/usr/share/desktop-base'), ('brand', '/usr/share/images/desktop-base'),
    ('brand', '/usr/share/icons/desktop-base'), ('brand', '/usr/share/icons/vendor'),
    ('brand', '/usr/share/icons/*/*/emblems/emblem-debian*'),
    # An icon of /usr/share/pixmaps is found by its name and these suffixes; waylinux-base-files
    # diverts debconf's logo aside (to *.distrib, a name no icon lookup finds).
    ('brand', '/usr/share/pixmaps/debian*.png'), ('brand', '/usr/share/pixmaps/debian*.svg'),
    ('brand', '/usr/share/pixmaps/debian*.xpm'),
    ('brand', '/usr/share/gnome-background-properties/debian*'), ('brand', '/usr/share/wallpapers/*'),
    ('brand', '/usr/share/plymouth/themes/*'), ('brand', '/usr/share/plasma/look-and-feel/org.debian.*'),
    ('brand', '/etc/skel/.face*'), ('brand', '/etc/xdg/kcm-about-distrorc'),
]
DEBIAN_BOOT_PATHS = BOOT_PATHS + [('boot', 'esp', '/EFI/debian'), ('boot', 'boot', '/vmlinuz-*-amd64'),
                                  ('boot', 'boot', '/initrd.img-*-amd64')]
DEBIAN_SHOWN_FILES = SHOWN_FILES + [
    ('identity', '/etc/motd'), ('identity', '/usr/share/gnome-background-properties/*.xml'),
    ('identity', '/usr/share/gdm/dconf/*'),
]
# The identity files the Debian packages write, read for a compound of the base's name (the
# trademark policy: the word on its own, "neither abbreviated or hyphenated, nor combined with
# any other word"), allowed lines included.
DEBIAN_IDENTITY = ('/usr/lib/os-release', '/etc/os-release', '/etc/issue', '/etc/issue.net', '/etc/motd',
                   '/etc/dpkg/origins/default')
COMPOUND = re.compile(r'(?i)[A-Za-z0-9][-_]?debian|debian[-_]?[A-Za-z0-9]')
# A gnome-background-properties entry shows its <name> only.
XML_NAME = re.compile(r'<name>')
# Files whose lines starting with '#' are comments, never shown (keyfiles, GRUB's defaults).
COMMENTED = ('/usr/share/glib-2.0/schemas/*', '/etc/dconf/db/*', '/usr/share/gdm/dconf/*',
             '/etc/gdm3/greeter.dconf-defaults', '/etc/default/grub', '/etc/default/grub.d/*')
# The settings that show artwork, and what each must name (the positive rules): (schema, key,
# profile, allowed path prefixes). A value is the last one GLib and dconf give for that profile.
BACKGROUNDS = '/usr/share/backgrounds/waylinux/'
LOGOS = ('/usr/share/pixmaps/waylinux-logo', '/usr/share/icons/hicolor/', brand_conf.VENDOR_LOGOS + '/')
SETTINGS = [
    ('org.gnome.desktop.background', 'picture-uri', 'user', (BACKGROUNDS,)),
    ('org.gnome.desktop.background', 'picture-uri-dark', 'user', (BACKGROUNDS,)),
    ('org.gnome.desktop.screensaver', 'picture-uri', 'user', (BACKGROUNDS,)),
    ('org.gnome.login-screen', 'logo', 'gdm', LOGOS),
]
# The compiled databases a dconf profile names by file (file-db:) that are made again from a
# folder of keyfiles at every start: Debian's gdm3 (48.0-2) compiles the login screen's defaults
# from /usr/share/gdm/dconf before it starts (gdm.service ExecStartPre=generate-config), so that
# folder is what the login screen reads, whether a compiled copy lies on the disk or not.
FILE_DBS = {'/var/lib/gdm3/greeter-dconf-defaults': '/usr/share/gdm/dconf'}
# The alternative the brand registers, and its folder.
ALTERNATIVES = {'vendor-logos': ('/usr/share/images/vendor-logos', brand_conf.VENDOR_LOGOS)}
PROFILES = {
    'ubuntu': dict(shown=SHOWN, packages=PACKAGES, paths=PATHS, boot_paths=BOOT_PATHS,
                   shown_files=SHOWN_FILES, attribution='/etc/legal', positive=False, kept=KEPT),
    # The exact exceptions are the earlier base's packages: the Debian image lists none of them,
    # so on Debian each is a finding like any other.
    'debian': dict(shown=DEBIAN_SHOWN, packages=DEBIAN_PACKAGES, paths=DEBIAN_PATHS,
                   boot_paths=DEBIAN_BOOT_PATHS, shown_files=DEBIAN_SHOWN_FILES, attribution='/etc/motd',
                   positive=True, kept={}),
}


def legal_allowed(base):
    """The attribution lines (/etc/legal, on Debian /etc/motd), from the brand's one configuration."""
    values = brand_conf.conf(base=base)
    return {line.strip() for line in brand_conf.legal(values, base).splitlines() if line.strip()}


class Image:
    """Read-only access to one built disk's root, boot and EFI partitions."""

    def __init__(self, raw, boot=True, scratch=None):
        self.raw = Path(raw)
        # The folder mtools run in (the check's private scratch folder).
        self.scratch = scratch
        self.layout = partitions(self.raw, boot)
        self.root = ext4.Ext4(self.raw, seconds=900, offset=self.layout['root'][0])
        self.boot = ext4.Ext4(self.raw, seconds=300, offset=self.layout['boot'][0]) if boot else None
        self._esp = None

    def close(self):
        self.root.close()
        if self.boot:
            self.boot.close()

    def fs(self, name):
        return {'root': self.root, 'boot': self.boot}[name]

    def boot_place(self, path):
        """(filesystem, path) of a path of /boot: the boot partition when the disk has one, else
        /boot in the root file system (the Debian disk today)."""
        return ('boot', path) if self.boot else ('root', '/boot' + path)

    def realpath(self, name, path, depth=0):
        """The path with every symbolic link resolved inside the filesystem, or None when a
        component is missing."""
        fs = self.fs(name)
        if depth > 16:
            raise ext4.Unsupported(f'symbolic link loop at {path}')
        inode, done = fs.inode(2), []
        parts = [p for p in os.path.normpath('/' + path).strip('/').split('/') if p]
        for index, part in enumerate(parts):
            if not stat.S_ISDIR(inode.mode):
                return None
            number = next((n for n, _k, entry in fs.entries(inode) if entry == part), None)
            if number is None:
                return None
            inode = fs.inode(number)
            if stat.S_ISLNK(inode.mode):
                target = self.link(fs, inode)
                base = '/' if target.startswith('/') else '/' + '/'.join(done)
                return self.realpath(name, os.path.join(base, target, *parts[index + 1:]), depth + 1)
            done.append(part)
        return '/' + '/'.join(done)

    def readlink(self, name, path):
        """The target of a symbolic link, or None when the path is not one."""
        inode = self.lookup(name, path, follow=False)
        if inode is None or not stat.S_ISLNK(inode.mode):
            return None
        return self.link(self.fs(name), inode)

    def lookup(self, name, path, follow=True, depth=0):
        """The inode of a path, or None; symbolic links are followed inside the filesystem."""
        fs = self.fs(name)
        if depth > 16:
            raise ext4.Unsupported(f'symbolic link loop at {path}')
        inode, done = fs.inode(2), []
        parts = [p for p in path.strip('/').split('/') if p]
        for index, part in enumerate(parts):
            if not stat.S_ISDIR(inode.mode):
                return None
            for number, _kind, entry in fs.entries(inode):
                if entry == part:
                    inode = fs.inode(number)
                    break
            else:
                return None
            done.append(part)
            last = index == len(parts) - 1
            if stat.S_ISLNK(inode.mode) and (follow or not last):
                target = self.link(fs, inode)
                base = '/' if target.startswith('/') else '/' + '/'.join(done[:-1])
                rest = '/'.join(parts[index + 1:])
                joined = os.path.normpath(os.path.join(base, target, rest)) if rest else \
                    os.path.normpath(os.path.join(base, target))
                return self.lookup(name, joined, follow, depth + 1)
        return inode

    @staticmethod
    def link(fs, inode):
        # A link longer than a path may be (PATH_MAX, 4096 with its end) is refused before it is read.
        if inode.size > 4095:
            raise ext4.Unsupported(f'symbolic link inode {inode.number} of {inode.size} bytes')
        if inode.size < 60 and not inode.flags & (ext4.EXTENTS_FL | ext4.INLINE_FL):
            return inode.block[:inode.size].decode('utf-8', 'surrogateescape')
        return fs.read(inode).decode('utf-8', 'surrogateescape')

    def glob(self, name, pattern):
        """Paths matching a glob; a wildcard matches names in one directory level, as fnmatch
        does, in any component."""
        folder, leaf = pattern.rsplit('/', 1)
        if any(c in folder for c in '*?['):
            folders = self.glob(name, folder)
        else:
            folders = [folder]
        found = []
        fs = self.fs(name)
        for path in folders:
            directory = self.lookup(name, path or '/')
            if directory is None or not stat.S_ISDIR(directory.mode):
                continue
            found += [f'{path}/{entry}' for _n, _k, entry in fs.entries(directory)
                      if entry not in ('.', '..') and fnmatch.fnmatchcase(entry, leaf)]
        return sorted(found)

    def text(self, name, path):
        inode = self.lookup(name, path)
        if inode is None or not stat.S_ISREG(inode.mode):
            return None
        return self.fs(name).read(inode, limit=4 * 1024 * 1024).decode('utf-8', 'replace')

    def data(self, name, path, limit):
        """The bytes of a regular file of at most `limit` bytes, or None when it is not there;
        a larger file is refused."""
        inode = self.lookup(name, path)
        if inode is None or not stat.S_ISREG(inode.mode):
            return None
        if inode.size > limit:
            raise Unreadable(f'{path} is larger than {limit} bytes')
        return self.fs(name).read(inode)

    def esp_paths(self):
        """Every path on the EFI partition, from mtools."""
        if self._esp is None:
            offset = self.layout['esp'][0]
            listing = run_tool(['mdir', '-i', f'{self.raw}@@{offset}', '-/', '-b', '::/'], writes=0,
                               cwd=self.scratch, env={**os.environ, 'MTOOLS_SKIP_CHECK': '1'})
            listed = sorted(line.strip()[2:] if line.startswith('::') else line.strip()
                            for line in listing.decode('utf-8', 'replace').splitlines() if line.strip())
            # mdir ends a folder's name with '/'; the paths are kept without it.
            self._esp = ['/' + p.strip('/') for p in listed]
            self._esp_folders = {'/' + p.strip('/') for p in listed if p.endswith('/')}
        return self._esp

    def esp_regular(self):
        """The EFI partition's files, without its folders (mtype given a folder types its files)."""
        return [p for p in self.esp_paths() if p not in self._esp_folders]

    def esp_file(self, path):
        offset = self.layout['esp'][0]
        return run_tool(['mtype', '-i', f'{self.raw}@@{offset}', f'::{path}'], writes=0,
                        cwd=self.scratch, env={**os.environ, 'MTOOLS_SKIP_CHECK': '1'})


def installed_packages(image):
    status = image.text('root', '/var/lib/dpkg/status') or ''
    names = []
    for record in status.split('\n\n'):
        name = re.search(r'^Package: (\S+)', record, re.M)
        state = re.search(r'^Status: (.*)$', record, re.M)
        if name and state and state[1].split()[-1] in ('installed', 'half-installed', 'unpacked',
                                                        'half-configured', 'triggers-awaited',
                                                        'triggers-pending'):
            names.append(name[1])
    return names


def pe_section(data, wanted):
    """The bytes of one PE section, or None."""
    # Every offset is checked against the file's length first: a short or malformed header is
    # not a PE file (firmware loads none such), never an error.
    if len(data) < 0x40 or data[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b'PE\0\0':
        return None
    count, optional = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
    table = pe + 24 + optional
    if table + 40 * count > len(data):
        return None
    for i in range(count):
        name, vsize, _addr, size, pointer = struct.unpack_from('<8sIIII', data, table + 40 * i)
        if name.rstrip(b'\0') == wanted:
            return data[pointer:pointer + min(size, vsize or size)]
    return None


def pe_files(image):
    """(partition, path, bytes) of every PE file on the EFI partition and in /boot (the boot
    partition, or the root file system's /boot)."""
    for path in image.esp_regular():
        data = image.esp_file(path)
        if data and data[:2] == b'MZ':
            yield 'esp', path, data
    name, top = image.boot_place('')
    fs = image.fs(name)
    start = image.lookup(name, top or '/')
    if start is None or not stat.S_ISDIR(start.mode):
        return
    folders = [(top, start)]
    while folders:
        folder, inode = folders.pop()
        for number, _kind, entry in fs.entries(inode):
            child = fs.inode(number)
            path = f'{folder}/{entry}'
            if stat.S_ISDIR(child.mode):
                folders.append((path, child))
            elif stat.S_ISREG(child.mode) and 0x40 <= child.size <= ext4.MAX_FILE and \
                    fs.read(child, limit=2) == b'MZ':
                yield name, path, fs.read(child)


def enabled_sources(path, text):
    """(line, entry) of each archive source APT would use."""
    found = []
    if path.endswith('.sources'):
        # deb822: stanzas apart by blank lines; a stanza is used unless it says Enabled: no.
        stanza, first = [], None
        for number, line in enumerate(text.splitlines() + [''], 1):
            if line.strip() and not line.lstrip().startswith('#'):
                stanza.append(line)
                first = first or number
                continue
            if not line.strip() and stanza:
                fields = {k.strip().lower(): v.strip() for k, _s, v in (l.partition(':') for l in stanza if ':' in l)}
                if fields.get('enabled', 'yes').lower() not in ('no', 'false', '0') and 'uris' in fields:
                    found.append((first, f"URIs: {fields['uris']}"[:160]))
                stanza, first = [], None
    else:
        found = [(number, line.strip()[:160]) for number, line in enumerate(text.splitlines(), 1)
                 if re.match(r'\s*deb(-src)?\s', line)]
    return found


def shown_findings(image, group, path, text, kind='root', os_release=False, *, base):
    findings = []
    profile = PROFILES[base]
    legal = legal_allowed(base) if path == profile['attribution'] and kind == 'root' else set()
    lines_rule = SHOWN_LINES.get(Path(path).suffix)
    if base != 'ubuntu' and path.startswith('/usr/share/gnome-background-properties/'):
        lines_rule = XML_NAME
    group = next((g for pattern, g in FILE_GROUPS if fnmatch.fnmatchcase(path, pattern)), group)
    # A script shows what it prints, not its comments.
    script = path.startswith('/etc/update-motd.d/') or base != 'ubuntu' and kind == 'root' and \
        any(fnmatch.fnmatchcase(path, pattern) for pattern in COMMENTED)
    for number, line in enumerate(text.splitlines(), 1):
        if lines_rule and not lines_rule.match(line):
            continue
        if script and line.lstrip().startswith('#'):
            continue
        if not profile['shown'].search(line):
            continue
        if line.strip() in legal or (os_release or path.endswith('/os-release')) and \
                OS_RELEASE_ALLOWED.match(line):
            continue
        if os_release and kind in ('esp', 'boot') and LOADER_VERSION.match(line.strip()):
            continue
        findings.append((group, 'shown-name', f'{kind}:{path}:{number}', line.strip()[:160]))
    return findings


def boot_findings(image, packages, base):
    """The boot group: way-previewkernel's seam (kernels, boot entries, EFI signatures)."""
    findings = []
    for group, pattern in BOOT_RULES:
        for name in packages:
            if fnmatch.fnmatchcase(name, pattern):
                findings.append((group, 'package', name, pattern))
    for group, part, pattern in PROFILES[base]['boot_paths']:
        if part == 'esp':
            hits = [(part, p) for p in image.esp_paths() if fnmatch.fnmatchcase(p.lower(), pattern.lower())]
        else:
            name, place = image.boot_place(pattern)
            hits = [(name, hit) for hit in image.glob(name, place)]
        findings += [(group, 'path', f'{name}:{hit}', pattern) for name, hit in hits]
    return findings


def denied(path, base):
    """Whether a root path is, or is inside, a denied path of the base's PATHS. A file name that
    holds the base's name (a package's own, such as which.debianutils) is not shown by itself."""
    parts = path.rstrip('/').split('/')
    ancestors = ['/'.join(parts[:i]) for i in range(2, len(parts) + 1)]
    return any(fnmatch.fnmatchcase(a, pattern) for a in ancestors for _g, pattern in PROFILES[base]['paths'])


def keyfile(text):
    """{(schema, key): value} of a GSettings override or a dconf keyfile; dconf's paths
    (org/gnome/x) are read as the schema ids they hold (org.gnome.x)."""
    values, group = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        match = re.fullmatch(r'\[([^]]*)\]', line)
        if match:
            group = match[1].strip().strip('/').replace('/', '.')
            continue
        key, sep, value = line.partition('=')
        if group is not None and sep and re.fullmatch(r'[a-z0-9-]+', key.strip()):
            values[(group, key.strip())] = value.strip()
    return values


def keyfiles(image, folder):
    """The keyfiles of a folder in the order they are applied (the last one wins)."""
    files = []
    for path in image.glob('root', folder.rstrip('/') + '/*'):
        text = image.text('root', path)
        if text is not None:
            files.append((path, text))
    return files


def effective(image, profile):
    """{(schema, key): (value, where)} as a profile's sessions read it: the schema overrides in
    name order (the last wins, as glib-compile-schemas applies them), then the profile's dconf
    databases from the last to the first (the first wins), each database's keyfiles in name
    order. The user's own database is empty in an image and is not read."""
    values = {}
    for path, text in keyfiles(image, '/usr/share/glib-2.0/schemas'):
        if path.endswith('.gschema.override'):
            values.update({k: (v, path) for k, v in keyfile(text).items()})
    text = image.text('root', f'/etc/dconf/profile/{profile}') or \
        image.text('root', f'/usr/share/dconf/profile/{profile}') or ''
    databases = [line.strip() for line in text.splitlines() if line.strip() and not line.startswith('#')]
    for entry in reversed(databases):
        kind, _sep, name = entry.partition(':')
        if kind == 'system-db' and re.fullmatch(r'[A-Za-z0-9_.-]+', name):
            folder = f'/etc/dconf/db/{name}.d'
        elif kind == 'file-db' and name in FILE_DBS:
            folder = FILE_DBS[name]
        else:
            continue
        for path, body in keyfiles(image, folder):
            values.update({k: (v, path) for k, v in keyfile(body).items()})
    return values


class Unreadable(Exception):
    """A compiled settings file this check refuses to read (the reason is the message)."""


# Bounds of the compiled settings reader: the file size, the items of one table, the depth of a
# key's parent chain, of a nested GVariant type and of variants held in variants, and the work
# of one lookup (items and parent-chain steps looked at).
GVDB_MAX = 16 * 1024 * 1024
GVDB_ITEMS = 200_000
GVDB_DEPTH = 64
GVDB_WORK = 100_000


def gvdb_hash(key):
    """GLib's GVDB key hash (djb over signed bytes), as its builder stores it for a full key."""
    value = 5381
    for byte in key:
        value = (value * 33 + (byte - 256 if byte > 127 else byte)) & 0xFFFFFFFF
    return value


class GvdbTable:
    """One hash table of a GVDB file (GLib's compiled settings: gschemas.compiled, a dconf
    database). Only the little-endian form of version 0 is read. Nothing is expanded: a key is
    looked up as GLib looks it up (its hash names a bucket; an item of that bucket with that
    hash is the key when its own key and its parents' keys, read from the end, spell it), within
    the bounds above; anything outside them, or any pointer outside the file, is refused."""

    def __init__(self, data, start, end):
        if not 0 <= start <= end <= len(data) or end - start < 8:
            raise Unreadable('a table outside the file')
        self.data = data
        bloom, self.buckets = struct.unpack_from('<II', data, start)
        bloom &= (1 << 27) - 1
        self.bucket_at = start + 8 + 4 * bloom
        self.first = self.bucket_at + 4 * self.buckets
        if self.first > end or (end - self.first) % 24:
            raise Unreadable('a table of the wrong size')
        self.count = (end - self.first) // 24
        if self.count > GVDB_ITEMS:
            raise Unreadable('a table with too many items')

    @classmethod
    def root(cls, data):
        if len(data) < 24 or data[:8] != b'GVariant':
            raise Unreadable('not a little-endian GVDB file')
        version, _options, start, end = struct.unpack_from('<IIII', data, 8)
        if version != 0:
            raise Unreadable(f'GVDB version {version}')
        return cls(data, start, end)

    def item(self, index):
        return struct.unpack_from('<IIIHccII', self.data, self.first + 24 * index)

    def get(self, name):
        """(type, value start, value end) of a full key, or None."""
        key = name.encode('utf-8')
        if not self.buckets or not self.count:
            return None
        hashed = gvdb_hash(key)
        bucket = hashed % self.buckets
        first = struct.unpack_from('<I', self.data, self.bucket_at + 4 * bucket)[0]
        last = struct.unpack_from('<I', self.data, self.bucket_at + 4 * (bucket + 1))[0] \
            if bucket + 1 < self.buckets else self.count
        if not first <= last <= self.count:
            raise Unreadable('a bucket outside its table')
        work = 0
        for index in range(first, last):
            work += 1
            if work > GVDB_WORK:
                raise Unreadable('a lookup that takes too much work')
            item = self.item(index)
            if item[0] != hashed:
                continue
            found, steps = self.spells(index, key)
            work += steps
            if found:
                kind, start, end = item[4].decode('latin-1'), item[6], item[7]
                if kind in ('v', 'H') and not 0 <= start <= end <= len(self.data):
                    raise Unreadable('a value outside the file')
                return kind, start, end
        return None

    def spells(self, index, key):
        """Whether an item's key with its parents' keys is `key`, and the steps it took."""
        rest = key
        for step in range(1, GVDB_DEPTH + 2):
            _hash, parent, key_start, key_size, _k, _u, _a, _b = self.item(index)
            if key_start + key_size > len(self.data):
                raise Unreadable('a key outside the file')
            own = self.data[key_start:key_start + key_size]
            if len(own) > len(rest) or not rest.endswith(own):
                return False, step
            rest = rest[:len(rest) - len(own)]
            if parent == 0xFFFFFFFF:
                return not rest, step
            if parent >= self.count:
                raise Unreadable('a key with a parent outside its table')
            index = parent
        raise Unreadable('a key whose parent chain does not end')


def gvdb_value(data, table, name):
    """The variant stored under a key ('v' item), as (type string, bytes), or None."""
    entry = table.get(name)
    if entry is None or entry[0] != 'v':
        return None
    blob = data[entry[1]:entry[2]]
    cut = blob.rfind(b'\0')
    if cut < 0:
        raise Unreadable(f'{name}: a variant without its type')
    kind = blob[cut + 1:].decode('ascii', 'replace')
    if variant_type_end(kind, 0) != len(kind):
        raise Unreadable(f'{name}: a variant of an unreadable type')
    return kind, blob[:cut]


FIXED = {'b': 1, 'y': 1, 'n': 2, 'q': 2, 'i': 4, 'u': 4, 'h': 4, 'x': 8, 't': 8, 'd': 8}


def variant_type_end(kind, at, depth=0):
    """The end of the one complete GVariant type that starts at `at`, or -1."""
    if depth > GVDB_DEPTH or at >= len(kind):
        return -1
    c = kind[at]
    if c in FIXED or c in 'sogv':
        return at + 1
    if c in 'am':
        return variant_type_end(kind, at + 1, depth + 1)
    if c in '({':
        close = ')' if c == '(' else '}'
        at += 1
        while at < len(kind) and kind[at] != close:
            at = variant_type_end(kind, at, depth + 1)
            if at < 0:
                return -1
        return at + 1 if at < len(kind) else -1
    return -1


def variant_string(kind, blob, depth=0):
    """A string GVariant ('s'), or a variant holding one (at most GVDB_DEPTH variants deep), or
    the first member of a tuple whose first member is one (a compiled schema stores a key as
    (default, ...)); None for any other."""
    if kind == 'v':
        if depth >= GVDB_DEPTH:
            raise Unreadable(f'a value held in more than {GVDB_DEPTH} variants')
        cut = blob.rfind(b'\0')
        return None if cut < 0 else variant_string(blob[cut + 1:].decode('ascii', 'replace'), blob[:cut], depth + 1)
    if kind == 's':
        if not blob.endswith(b'\0') or b'\0' in blob[:-1]:
            raise Unreadable('a string without its end')
        return blob[:-1].decode('utf-8', 'replace')
    if kind.startswith('(') and kind[1:2] == 's':
        end = variant_type_end(kind, 1)
        if end == len(kind) - 1:
            # The only member: it fills the tuple.
            return variant_string('s', blob)
        size = len(blob)
        width = 1 if size <= 0xFF else 2 if size <= 0xFFFF else 4 if size <= 0xFFFFFFFF else 8
        if size < width:
            raise Unreadable('a tuple shorter than its framing')
        # A non-fixed member that is not the last ends where the tuple's last framing offset says.
        stop = int.from_bytes(blob[size - width:], 'little')
        if stop > size - width:
            raise Unreadable('a tuple member outside the tuple')
        return variant_string('s', blob[:stop])
    return None


def compiled_value(image, profile, schema, key, schemas):
    """(value, where) of one key as GSettings reads it for a dconf profile: the first compiled
    database of the profile that has it (the user's own database is not in an image, so a
    profile's user-db is not read), else the compiled schema default (overrides included).
    Unreadable is raised for a file the reader refuses."""
    text = image.text('root', f'/etc/dconf/profile/{profile}') or \
        image.text('root', f'/usr/share/dconf/profile/{profile}') or ''
    name = '/' + schema.replace('.', '/') + '/' + key
    for entry in (line.strip() for line in text.splitlines()):
        kind, _sep, where = entry.partition(':')
        if kind == 'system-db' and re.fullmatch(r'[A-Za-z0-9_.-]+', where):
            path = f'/etc/dconf/db/{where}'
        elif kind == 'file-db' and where in FILE_DBS:
            # Made again from its folder at every start of the login manager (gdm3's
            # generate-config): what the screen reads is that folder, whatever lies compiled.
            values = {}
            for source, body in keyfiles(image, FILE_DBS[where]):
                values.update({k: (v, source) for k, v in keyfile(body).items()})
            if (schema, key) in values:
                value, source = values[(schema, key)]
                return unquote(value), f'{source} (compiled into {where} at each start)'
            continue
        elif kind == 'file-db' and where.startswith('/'):
            path = where
        else:
            continue
        data = image.data('root', path, GVDB_MAX)
        if data is None:
            continue
        found = gvdb_value(data, GvdbTable.root(data), name)
        if found is not None:
            return variant_string(*found), f'{path} {name}'
    data, table = schemas
    entry = table.get(schema)
    if entry is None or entry[0] != 'H':
        return None, f'{SCHEMAS} {schema}: no such schema'
    found = gvdb_value(data, GvdbTable(data, entry[1], entry[2]), key)
    if found is None:
        return None, f'{SCHEMAS} {schema} {key}: no such key'
    return variant_string(*found), f'{SCHEMAS} {schema} {key}'


SCHEMAS = '/usr/share/glib-2.0/schemas/gschemas.compiled'


def alternative_record(text):
    """(master link, [choices]) of an update-alternatives record, or None when it cannot be read:
    the mode, the link, the slaves (name, link) up to an empty line, then each choice (its path,
    its priority, one path per slave) up to an empty line."""
    lines = text.split('\n')
    if len(lines) < 4 or lines[0] not in ('auto', 'manual') or not lines[1].startswith('/'):
        return None
    at, slaves = 2, 0
    while at < len(lines) and lines[at] != '':
        at += 2
        slaves += 1
    at += 1
    choices = []
    while at < len(lines) and lines[at] != '' and len(choices) < 10_000:
        if at + 1 >= len(lines) or not lines[at + 1].lstrip('-').isdigit():
            return None
        choices.append(lines[at])
        at += 2 + slaves
    return lines[1], choices


def unquote(value):
    match = re.fullmatch(r"'([^'\\]*)'", value)
    return match[1] if match else None


def positive_findings(image, base):
    """The rules that require the brand's own files where Debian's artwork hides behind paths
    that do not name it."""
    findings = []
    values = brand_conf.conf(base=base)
    # dpkg's vendor is the brand's, child of Debian.
    origin = f'/etc/dpkg/origins/{values["ID"]}'
    vendor = image.text('root', origin) or ''
    if image.realpath('root', '/etc/dpkg/origins/default') != origin or \
            f'Vendor: {values["NAME"]}' not in vendor.splitlines() or 'Parent: Debian' not in vendor.splitlines():
        findings.append(('identity', 'vendor', 'root:/etc/dpkg/origins/default',
                         f'dpkg\'s vendor is not {values["NAME"]} with Parent: Debian'))
    # Every identity file of the packages, and every file it hides, is diverted by
    # waylinux-base-files.
    lines = (image.text('root', '/var/lib/dpkg/diversions') or '').splitlines()
    diverted = {tuple(lines[i:i + 3]) for i in range(0, len(lines) - 2, 3)}
    for path in brand_conf.BASES[base]['diverted'] + brand_conf.BASES[base]['hidden']:
        if (path, path + '.distrib', 'waylinux-base-files') not in diverted:
            findings.append(('identity', 'diversion', f'root:{path}', 'not diverted by waylinux-base-files'))
    # The brand's alternatives are registered (dpkg's record names the link and the brand's
    # folder among its choices) and in effect (both links resolve to that folder); no
    # alternative's record (its links and choices) names a denied path, and no link of
    # /etc/alternatives points at one.
    for name, (link, folder) in ALTERNATIVES.items():
        target = image.readlink('root', f'/etc/alternatives/{name}')
        folder_inode = image.lookup('root', folder)
        record = alternative_record(image.text('root', f'/var/lib/dpkg/alternatives/{name}') or '')
        if record is None or record[0] != link or folder not in record[1]:
            findings.append(('brand', 'alternative', f'root:/var/lib/dpkg/alternatives/{name}',
                             f'not registered with the link {link} and the choice {folder}'))
        if image.readlink('root', link) != f'/etc/alternatives/{name}' or target != folder or \
                folder_inode is None or not stat.S_ISDIR(folder_inode.mode):
            findings.append(('brand', 'alternative', f'root:/etc/alternatives/{name}',
                             f'{link} does not resolve to {folder} (is {str(target)[:120]!r})'))
    for path in image.glob('root', '/var/lib/dpkg/alternatives/*'):
        text = image.text('root', path) or ''
        for choice in sorted({line.strip() for line in text.splitlines() if line.startswith('/')}):
            if denied(choice, base):
                findings.append(('brand', 'alternative-choice', f'root:{path}', choice[:160]))
    for path in image.glob('root', '/etc/alternatives/*'):
        target = image.readlink('root', path)
        if target and denied(target, base):
            findings.append(('brand', 'alternative-choice', f'root:{path}', target[:160]))
    # The effective settings name the brand's files, and the background is drawn.
    # Twice: as GNOME reads them now (the compiled schemas and dconf databases), and as the
    # sources give them (what the next compile makes). Both must name the brand's files.
    profiles = {}
    try:
        data = image.data('root', SCHEMAS, GVDB_MAX)
        if data is None:
            raise Unreadable(f'{SCHEMAS} is not there')
        schemas = (data, GvdbTable.root(data))
    except Unreadable as error:
        schemas = None
        findings.append(('brand', 'setting', f'root:{SCHEMAS}', f'compiled settings unreadable: {error}'[:160]))

    def own_file(value, prefixes):
        path = value or ''
        path = path[len('file://'):] if path.startswith('file://') else path
        real = image.realpath('root', path) if path.startswith('/') else None
        inode = image.lookup('root', real) if real else None
        return bool(inode is not None and stat.S_ISREG(inode.mode) and any(real.startswith(p) for p in prefixes))

    for schema, key, profile, prefixes in SETTINGS:
        current = profiles.setdefault(profile, effective(image, profile))
        value, where = current.get((schema, key), ('', 'no setting'))
        if not own_file(unquote(value), prefixes):
            findings.append(('brand', 'setting', f'root:{where}', f'{schema} {key}={value[:120]} is not the brand\'s file'))
        if schemas is None:
            continue
        try:
            value, where = compiled_value(image, profile, schema, key, schemas)
        except Unreadable as error:
            findings.append(('brand', 'setting', f'root:{profile} profile', f'compiled settings unreadable: {error}'[:160]))
            continue
        if not own_file(value, prefixes):
            findings.append(('brand', 'setting', f'root:{where}'[:160],
                             f'compiled {schema} {key}={str(value)[:100]!r} is not the brand\'s file'))
    value, where = profiles['user'].get(('org.gnome.desktop.background', 'picture-options'), ('', ''))
    if unquote(value) == 'none':
        findings.append(('brand', 'background-drawn', f'root:{where}', 'org.gnome.desktop.background picture-options=none'))
    if schemas is not None:
        try:
            value, where = compiled_value(image, 'user', 'org.gnome.desktop.background', 'picture-options', schemas)
        except Unreadable as error:
            value, where = None, None
            findings.append(('brand', 'setting', 'root:user profile', f'compiled settings unreadable: {error}'[:160]))
        if value == 'none':
            findings.append(('brand', 'background-drawn', f'root:{where}'[:160],
                             'compiled org.gnome.desktop.background picture-options=none'))
    # No compound of the base's name in the identity files, allowed lines included.
    for path in DEBIAN_IDENTITY:
        for number, line in enumerate((image.text('root', path) or '').splitlines(), 1):
            if COMPOUND.search(line):
                findings.append(('identity', 'compound-name', f'root:{path}:{number}', line.strip()[:160]))
    return findings


def open_image(raw, base, scratch=None):
    """The disk read in the base's layout: the earlier base's always has a boot partition; the
    Debian disk has none today and may get one (both are read)."""
    if base == 'ubuntu':
        return Image(raw, scratch=scratch)
    try:
        partitions(Path(raw))
        return Image(raw, scratch=scratch)
    except ValueError:
        return Image(raw, boot=False, scratch=scratch)


def check(raw, base, scratch=None):
    image = open_image(raw, base, scratch)
    profile = PROFILES[base]
    try:
        findings, kept = [], []
        packages = installed_packages(image)
        if not packages:
            findings.append(('identity', 'unreadable', '/var/lib/dpkg/status', 'no installed packages'))
        for group, pattern in profile['packages']:
            for name in packages:
                if not fnmatch.fnmatchcase(name, pattern):
                    continue
                users = [user for user in profile['kept'].get(name, ((), ''))[0] if user in packages]
                if users:
                    kept.append((group, name, pattern, users))
                else:
                    findings.append((group, 'package', name, pattern))
        for group, pattern in profile['paths']:
            findings += [(group, 'path', f'root:{hit}', pattern) for hit in image.glob('root', pattern)]
        seen = set()
        for group, pattern in profile['shown_files']:
            for path in (image.glob('root', pattern) if '*' in pattern else [pattern]):
                if path in seen:
                    continue
                seen.add(path)
                if path.startswith('/etc/update-motd.d/') and not MOTD_RUN.match(path.rsplit('/', 1)[1]):
                    continue
                text = image.text('root', path)
                if text is not None:
                    findings += shown_findings(image, group, path, text, base=base)
        # The image must say who it is: os-release present and naming the brand.
        values = brand_conf.conf(base=base)
        release = image.text('root', '/etc/os-release') or ''
        if f'ID={values["ID"]}' not in release.splitlines():
            findings.append(('identity', 'os-release', 'root:/etc/os-release', f'ID is not {values["ID"]}'))
        logo = image.lookup('root', f'/usr/share/icons/hicolor/scalable/apps/{values["LOGO"]}.svg')
        if logo is None:
            findings.append(('brand', 'logo', 'root:/usr/share/icons/hicolor', f'{values["LOGO"]} icon missing'))
        # The boot menu as GRUB shows it, where the disk keeps /boot.
        for path in ('/grub/grub.cfg', '/grub/way-bios.cfg'):
            name, place = image.boot_place(path)
            text = image.text(name, place)
            if text is not None:
                menu = '\n'.join(line if re.match(r'\s*(menuentry|submenu)\b', line) else ''
                                 for line in text.splitlines())
                findings += shown_findings(image, 'identity', place, menu, name, base=base)
        # A unified kernel image carries a copy of os-release that boot menus show: every PE file
        # on the EFI and boot partitions, wherever it is placed.
        for kind, path, data in pe_files(image):
            osrel = pe_section(data, b'.osrel')
            if osrel is not None:
                text = osrel.decode('utf-8', 'replace')
                findings += shown_findings(image, 'identity', path, text, kind, True, base=base)
                if profile['positive']:
                    findings += [('identity', 'compound-name', f'{kind}:{path}:{number}', line.strip()[:160])
                                 for number, line in enumerate(text.splitlines(), 1) if COMPOUND.search(line)]
        for pattern in SOURCES:
            for path in (image.glob('root', pattern) if '*' in pattern else [pattern]):
                text = image.text('root', path)
                if text is not None:
                    findings += [('services', 'archive-source', f'root:{path}:{line}', entry)
                                 for line, entry in enabled_sources(path, text)]
        findings += boot_findings(image, packages, base)
        if profile['positive']:
            findings += positive_findings(image, base)
        return findings, len(packages), kept
    finally:
        image.close()


def other_layout(raw):
    """The os-release ID of a disk the earlier base's rules (the default) do not judge: a disk in
    the Debian base's earlier layout (no boot partition), or a fresh-root Debian disk (with a boot
    partition) whose os-release is still Debian's; None for any other disk."""
    try:
        partitions(Path(raw))
        boot = True
    except ValueError:
        boot = False
    image = Image(raw, boot=boot)
    try:
        text = image.text('root', '/etc/os-release') or ''
    finally:
        image.close()
    found = re.findall(r'^ID=["\']?([^"\'\n]*)', text, re.M)
    if boot:
        return 'debian' if found and found[0] == 'debian' else None
    return found[0][:40] if found else ''


class Refused(Exception):
    """The check stops: its one verdict line says this fixed reason (never the input's bytes)."""


class ToolFailed(Refused):
    """A host tool the check started did not give its answer (its name and how, both fixed)."""

    def __init__(self, tool, how):
        super().__init__(f'{tool} {how}')


# The host tools the check starts on the disk or its parts, each bounded: (seconds, bytes it may
# print on its standard output; on its error output at most 64 KiB). What each may write to disk
# is set where it is started: the converter its output image, the stated virtual size; mtools
# nothing. A tool's own text never reaches the verdict. BRAND_CHECK_TOOL_SECONDS and
# BRAND_CHECK_TOOL_PRINTS in the environment may only LOWER these (the tests' stand-ins).
TOOLS = {'qemu-img': (1800, 64 * 1024), 'mdir': (120, 16 * 1024 * 1024), 'mtype': (120, ext4.MAX_FILE)}
# mdir and mtype are the selected tool root's mtools, by path (tools/toolroot_select.py: WL_TOOLROOT;
# unset, / in a Debian builder guest, else local/toolroot-debian), never the machine's: a clean
# Debian machine has no mtools. A root without one is that tool's refusal ("is not in the selected
# tool root"). qemu-img is the name tools/toolroot-bin gives the tool root's converter.
ROOT_TOOLS = {'mdir': 'usr/bin/mdir', 'mtype': 'usr/bin/mtype'}
TOOL_ERRORS = 64 * 1024
# The largest disk image the converter is given: what its header states, at most this.
IMAGE_MAX = 64 * 1024 ** 3
# How long the members of a tool's session may take to be gone once they are killed.
SESSION_GONE = 5


def lowered(name, bound):
    try:
        return max(1, min(bound, int(os.environ.get(name, bound))))
    except ValueError:
        return bound


def session_members(session):
    """The live processes whose session is `session`, read from /proc (a zombie is dead and is
    not counted)."""
    members = []
    for entry in os.listdir('/proc'):
        if not entry.isdigit():
            continue
        try:
            with open(f'/proc/{entry}/stat', 'rb') as stream:
                line = stream.read(4096)
        except OSError:
            continue
        fields = line[line.rfind(b')') + 2:].split()
        # After the name: state, parent, process group, session.
        if len(fields) > 3 and fields[0] != b'Z' and fields[3] == str(session).encode():
            members.append(int(entry))
    return members


def leader_status(proc):
    """The tool's first process's exit as (code, signal), or None while it runs; it is NOT
    reaped, so its process id (the session's id) cannot be taken by another process yet."""
    found = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if found is None or found.si_pid == 0:
        return None
    if found.si_code == os.CLD_EXITED:
        return found.si_status, 0
    return 0, found.si_status


def end_session(tool, proc):
    """Every member of the session the check made for the tool is killed and gone, whatever
    became of its first process: the session is looked at in /proc, not inferred from its
    leader; the leader is reaped last. A member still there after SESSION_GONE seconds is its
    own failure. Outside this: a child that leaves the session on purpose (setsid). The three
    tools are the project's own trusted host programs: this guards against leaving one of their
    processes behind; it is not a jail, and no host mechanism beyond sessions is used."""
    import time
    deadline = time.monotonic() + SESSION_GONE
    while True:
        for pid in session_members(proc.pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        if not session_members(proc.pid) and leader_status(proc) is not None:
            proc.wait()
            return
        if time.monotonic() > deadline:
            raise ToolFailed(tool, 'left a process behind')
        time.sleep(0.02)


def run_tool(argv, writes, cwd, env=None):
    """The standard output of a host tool run to its end within its bounds, or ToolFailed: it is
    missing, did not finish in time, printed or wrote more than its bound (the kernel stops it
    at the write bound), was killed, refused the input (a non-zero status), or left a process
    behind. It runs in a session of its own; on every ending the whole session is ended."""
    import resource
    import selectors
    import time
    tool = argv[0]
    seconds = lowered('BRAND_CHECK_TOOL_SECONDS', TOOLS[tool][0])
    prints = lowered('BRAND_CHECK_TOOL_PRINTS', TOOLS[tool][1])

    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (writes, writes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    if tool in ROOT_TOOLS:
        try:
            argv = [toolroot_select.program(ROOT_TOOLS[tool], f'{tool} (mtools)'), *argv[1:]]
        except toolroot_select.Missing:
            raise ToolFailed(tool, 'is not in the selected tool root') from None
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, cwd=cwd, env=env, preexec_fn=limits,
                                start_new_session=True)
    except FileNotFoundError:
        raise ToolFailed(tool, 'is missing') from None
    except OSError:
        raise ToolFailed(tool, 'could not be started') from None
    out, errors, failure, ended = bytearray(), 0, None, None
    deadline = time.monotonic() + seconds
    try:
        with selectors.DefaultSelector() as watch:
            watch.register(proc.stdout, selectors.EVENT_READ)
            watch.register(proc.stderr, selectors.EVENT_READ)
            while watch.get_map() and failure is None:
                left = deadline - time.monotonic()
                if left <= 0:
                    failure = f'did not finish within {seconds} s'
                    break
                for key, _mask in watch.select(timeout=min(left, 1.0)):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        watch.unregister(key.fileobj)
                    elif key.fileobj is proc.stdout:
                        out += chunk
                        if len(out) > prints:
                            failure = 'printed more than its bound'
                    else:
                        errors += len(chunk)
                        if errors > TOOL_ERRORS:
                            failure = 'printed more than its bound'
        while failure is None and ended is None:
            ended = leader_status(proc)
            if ended is None:
                if time.monotonic() > deadline:
                    failure = f'did not finish within {seconds} s'
                else:
                    time.sleep(0.02)
    finally:
        # The session is ended with signals only recorded meanwhile, so that a signal to the
        # check cannot cut its clean-up short; a recorded one is raised once it is done.
        was, GUARD['on'] = GUARD['on'], False
        try:
            end_session(tool, proc)
        finally:
            proc.stdout.close()
            proc.stderr.close()
            GUARD['on'] = was
        if was and GUARD['pending']:
            raise Signalled(GUARD['pending'])
    if failure:
        raise ToolFailed(tool, failure)
    code, killed = ended
    if killed == signal.SIGXFSZ:
        raise ToolFailed(tool, 'wrote more than its bound')
    if killed:
        raise ToolFailed(tool, 'was killed')
    if code:
        raise ToolFailed(tool, 'refused the input')
    return bytes(out)


def stated_size(disk):
    """The virtual size a qcow2 image's header states (big-endian, at byte 24), or Refused."""
    with open(disk, 'rb') as stream:
        header = stream.read(32)
    if len(header) < 32:
        raise Refused('the image header is short')
    size = struct.unpack_from('>Q', header, 24)[0]
    if not 0 < size <= IMAGE_MAX:
        raise Refused('the image states a size beyond the bound')
    return size


def private_raw(disk, scratch):
    """The raw disk to read: a qcow2 converted into the private scratch folder, within the
    converter's bounds (it may write at most the image's stated size), or the raw file itself."""
    with open(disk, 'rb') as stream:
        magic = stream.read(4)
    if magic != b'QFI\xfb':
        return Path(disk)
    size = stated_size(disk)
    raw = Path(scratch) / 'disk.raw'
    run_tool(['qemu-img', 'convert', '-O', 'raw', '-S', '4k', str(Path(disk).resolve()), str(raw)],
             writes=size + 1024 * 1024, cwd=scratch)
    return raw


def shown(text, limit=160):
    """Text of the disk as one finding field may show it: every character outside printable
    ASCII (and the backslash) escaped, at most `limit` characters, so no byte of the disk can
    end a line, start a terminal sequence or pass for a verdict."""
    out, length = [], 0
    for char in str(text):
        code = ord(char)
        piece = ('\\\\' if char == '\\' else char if 0x20 <= code < 0x7f else
                 f'\\x{code:02x}' if code < 0x100 else f'\\u{code:04x}' if code < 0x10000 else f'\\U{code:08x}')
        out.append(piece)
        length += len(piece)
        if length > limit:
            return ''.join(out)[:limit] + '...'
    return ''.join(out)


# At most this many finding lines a group; the rest are counted in one line.
FINDINGS_SHOWN = 500


def refusal(reason):
    return f'brand-check: FAIL (refused: {reason})'


def reason_of(error):
    """The fixed reason of an ending that is not a verdict on the disk: its kind only."""
    if isinstance(error, Refused):
        return str(error)
    if isinstance(error, Signalled):
        return f'interrupted by signal {signal_name(error.number)}'
    if isinstance(error, (ext4.Unsupported, Unreadable, ValueError, struct.error, RecursionError,
                          OSError, UnicodeError)):
        return f'the disk cannot be read ({type(error).__name__})'
    return f'internal error ({type(error).__name__})'


class QuietParser(argparse.ArgumentParser):
    """The check's arguments, read without ever printing: any fault in them is the one fixed
    refusal "bad arguments" (the offending argument is not repeated anywhere)."""

    def error(self, message):
        raise Refused('bad arguments')

    def exit(self, status=0, message=None):
        raise Refused('bad arguments')

    def print_usage(self, file=None):
        pass

    def print_help(self, file=None):
        pass


def remove_scratch(state):
    """The private scratch folder removed; still there is an error (the verdict becomes one)."""
    import shutil
    if state['scratch']:
        shutil.rmtree(state['scratch'])
        if os.path.lexists(state['scratch']):
            raise OSError('the scratch folder is still there')


def deliver(lines, status):
    """The verdict's lines written once: to the output, else to the error stream; when neither
    can be written, the status alone, and a failing one."""
    data = ('\n'.join(lines) + '\n').encode('ascii', 'backslashreplace')
    for fd in (1, 2):
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            return status
        except OSError:
            continue
    return status or 1


def main(argv=None):
    """The one top level. The verdict is computed (a refusal of any kind, a signal included, is
    `brand-check: FAIL (refused: <fixed reason>)`, status 1); then the scratch folder is removed
    (a failure to is the verdict); then the report file, if one was asked for, and the verdict's
    lines are written, once (deliver). Nothing else is printed, and never a traceback."""
    import warnings
    state = {'json': None, 'scratch': None}
    status, lines, report = 1, [refusal('internal error (start)')], None
    try:
        GUARD['on'] = True
        if GUARD['pending']:
            raise Signalled(GUARD['pending'])
        warnings.simplefilter('ignore')
        status, lines, report = judge(argv, state)
    except BaseException as error:  # noqa: B036  every ending is a verdict, by rule
        GUARD['on'] = False
        status, lines, report = 1, [refusal(reason_of(error))], {'verdict': 'fail', 'refused': reason_of(error)}
    GUARD['on'] = False
    try:
        remove_scratch(state)
    except BaseException:  # noqa: B036
        status, lines, report = 1, [refusal('the scratch folder could not be removed')], \
            {'verdict': 'fail', 'refused': 'the scratch folder could not be removed'}
    if state['json'] and report is not None:
        try:
            Path(state['json']).write_text(json.dumps(report, indent=2) + '\n')
        except BaseException:  # noqa: B036
            status, lines = 1, [refusal('the report file could not be written')]
    # A signal recorded while the guard was off (during the clean-up or the report) ends the
    # check as a signal does: never a PASS of an interrupted run.
    if GUARD['pending']:
        status, lines = 1, [refusal(f'interrupted by signal {signal_name(GUARD["pending"])}')]
    return deliver(lines, status)


def judge(argv, state):
    """(status, lines, report) of the check on the disk; it prints nothing."""
    import tempfile
    parser = QuietParser(description=__doc__.splitlines()[0], add_help=False, allow_abbrev=False)
    parser.add_argument('disk')
    # No default: a caller names the base whose rules judge the disk (the earlier base's, or
    # Debian's), so none judges a disk with the other base's rules by leaving it out.
    parser.add_argument('--base', choices=sorted(PROFILES), required=True)
    parser.add_argument('--enforce', default=','.join(GROUPS))
    parser.add_argument('--report', default='')
    parser.add_argument('--json')
    parser.add_argument('--builder', action='store_true')
    args = parser.parse_args(argv)
    state['json'] = args.json
    if args.builder:
        args.enforce, args.report = ','.join(LANDED), ','.join(g for g in GROUPS if g not in LANDED)
    enforce = [g for g in args.enforce.split(',') if g]
    report = [g for g in args.report.split(',') if g]
    if set(enforce + report) - set(GROUPS) or set(enforce) & set(report):
        raise Refused('bad groups')
    base_scratch = Path(os.environ.get('TMPDIR', ROOT / 'local/tmp'))
    state['scratch'] = tempfile.mkdtemp(prefix='brand-check-', dir=base_scratch)
    raw = private_raw(args.disk, state['scratch'])
    if args.base == 'ubuntu' and other_layout(raw) is not None:
        reason = ('the disk is in the Debian base\'s layout (no boot partition): the Debian base\'s rules '
                  'judge it, with --base debian')
        return 3, [f'brand-check: NOT RUN ({reason})'], {'verdict': 'not-run', 'reason': reason}
    findings, count, kept = check(raw, args.base, state['scratch'])
    failed, lines = 0, []
    for group in GROUPS:
        mine = [f for f in findings if f[0] == group]
        mode = 'enforced' if group in enforce else 'reported' if group in report else 'skipped'
        if mode == 'skipped':
            continue
        lines.append(f'brand-check {group} ({mode}): {len(mine)} finding(s)')
        for _g, rule, where, what in mine[:FINDINGS_SHOWN]:
            lines.append(f'  {shown(rule, 40)} {shown(where)}: {shown(what)}')
        if len(mine) > FINDINGS_SHOWN:
            lines.append(f'  ... and {len(mine) - FINDINGS_SHOWN} more')
        for _g, name, pattern, users in (k for k in kept if k[0] == group):
            lines.append(f'  kept {shown(name, 80)} ({shown(pattern, 80)}): needed by '
                         f'{shown(", ".join(users))}; {PROFILES[args.base]["kept"][name][1]}')
        failed += len(mine) if mode == 'enforced' else 0
    verdict = 'FAIL' if failed else 'PASS'
    lines.append(f'brand-check: {verdict} ({failed} enforced finding(s), {count} packages read'
                 f'{"" if args.base == "ubuntu" else ", base " + args.base})')
    data = {'base': args.base, 'packages': count, 'enforced': enforce, 'reported': report,
            'findings': [dict(zip(('group', 'rule', 'where', 'what'), f)) for f in findings],
            'kept': [dict(zip(('group', 'package', 'pattern', 'needed_by'), k)) for k in kept]}
    return (1 if failed else 0), lines, data


if __name__ == '__main__':
    sys.exit(main())
