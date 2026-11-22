#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build-time brand check of a BUILT image: the distributor's marks must not be shown.

    brand-check.py [--builder | --enforce G,.. --report G,..] [--json OUT] DISK

DISK is the raw canonical disk the builders make, or a qcow2 (converted to a private raw copy
under local/ first). It is read through the project's unprivileged readers only: the root and
boot filesystems with tools/release/ext4.py, the EFI partition with mtools. Nothing is mounted
and no name from the image becomes a host path.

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
resources (GResource bundles, compiled GSettings schemas, icon caches, message catalogs) and
GRUB or Plymouth theme folders; the packages that put the distributor's marks into such files
are deny-listed instead, so their carrier cannot be installed without a finding.

Enforced groups fail the check (exit 1) on any finding; reported groups are printed only.

The rules name the marks of the default base's distributor (Ubuntu). On an image built on the
Debian base (its os-release ID is debian, and it has no boot partition) the check does NOT RUN:
it prints "brand-check: NOT RUN" with the reason and exits 3, never 0, and its JSON says
"verdict": "not-run". The brand packages and these lists are re-aimed at Debian by the unit
after the Debian image (B6 way-debbrand); until then such an image may carry Debian's marks. The
default enforces every group: what a published preview needs, and what the image builders run
since the preview stack (all five groups landed). A finding names its group, rule and path.

A package that matches a rule but must stay is an exact exception (KEPT): one name, the kept
package that depends on it, and why it shows nothing to a person by itself. It is printed as kept,
not as a finding, and only while that dependent is installed; no pattern is widened for it.
"""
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


def legal_allowed():
    """The attribution lines of /etc/legal, from the brand's one configuration."""
    values = brand_conf.conf()
    return {line.strip() for line in brand_conf.legal(values).splitlines() if line.strip()}


class Image:
    """Read-only access to one built disk's root, boot and EFI partitions."""

    def __init__(self, raw, boot=True):
        self.raw = Path(raw)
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
        if inode.size < 60 and not inode.flags & (ext4.EXTENTS_FL | ext4.INLINE_FL):
            return inode.block[:inode.size].decode('utf-8', 'surrogateescape')
        return fs.read(inode).decode('utf-8', 'surrogateescape')

    def glob(self, name, pattern):
        """Paths matching a glob whose wildcards are in the last component only."""
        folder, leaf = pattern.rsplit('/', 1)
        directory = self.lookup(name, folder or '/')
        if directory is None or not stat.S_ISDIR(directory.mode):
            return []
        fs = self.fs(name)
        return sorted(f'{folder}/{entry}' for _n, _k, entry in fs.entries(directory)
                      if fnmatch.fnmatchcase(entry, leaf))

    def text(self, name, path):
        inode = self.lookup(name, path)
        if inode is None or not stat.S_ISREG(inode.mode):
            return None
        return self.fs(name).read(inode, limit=4 * 1024 * 1024).decode('utf-8', 'replace')

    def esp_paths(self):
        """Every path on the EFI partition, from mtools."""
        if self._esp is None:
            offset = self.layout['esp'][0]
            result = subprocess.run(['mdir', '-i', f'{self.raw}@@{offset}', '-/', '-b', '::/'],
                                    capture_output=True, text=True, env={**os.environ, 'MTOOLS_SKIP_CHECK': '1'})
            if result.returncode:
                raise RuntimeError(f'mdir failed: {result.stderr.strip()}')
            listed = sorted(line.strip()[2:] if line.startswith('::') else line.strip()
                            for line in result.stdout.splitlines() if line.strip())
            # mdir ends a folder's name with '/'; the paths are kept without it.
            self._esp = ['/' + p.strip('/') for p in listed]
            self._esp_folders = {'/' + p.strip('/') for p in listed if p.endswith('/')}
        return self._esp

    def esp_regular(self):
        """The EFI partition's files, without its folders (mtype given a folder types its files)."""
        return [p for p in self.esp_paths() if p not in self._esp_folders]

    def esp_file(self, path):
        offset = self.layout['esp'][0]
        result = subprocess.run(['mtype', '-i', f'{self.raw}@@{offset}', f'::{path}'],
                                capture_output=True, env={**os.environ, 'MTOOLS_SKIP_CHECK': '1'})
        return result.stdout if result.returncode == 0 else None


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
    if len(data) < 0x40 or data[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        return None
    count, optional = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
    table = pe + 24 + optional
    for i in range(count):
        name, vsize, _addr, size, pointer = struct.unpack_from('<8sIIII', data, table + 40 * i)
        if name.rstrip(b'\0') == wanted:
            return data[pointer:pointer + min(size, vsize or size)]
    return None


def pe_files(image):
    """(partition, path, bytes) of every PE file on the EFI partition and the boot partition."""
    for path in image.esp_regular():
        data = image.esp_file(path)
        if data and data[:2] == b'MZ':
            yield 'esp', path, data
    fs = image.fs('boot')
    folders = [('', fs.inode(2))]
    while folders:
        folder, inode = folders.pop()
        for number, _kind, entry in fs.entries(inode):
            child = fs.inode(number)
            path = f'{folder}/{entry}'
            if stat.S_ISDIR(child.mode):
                folders.append((path, child))
            elif stat.S_ISREG(child.mode) and 0x40 <= child.size <= ext4.MAX_FILE and \
                    fs.read(child, limit=2) == b'MZ':
                yield 'boot', path, fs.read(child)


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


def shown_findings(image, group, path, text, kind='root', os_release=False):
    findings = []
    legal = legal_allowed() if path == '/etc/legal' else set()
    lines_rule = SHOWN_LINES.get(Path(path).suffix)
    group = next((g for pattern, g in FILE_GROUPS if fnmatch.fnmatchcase(path, pattern)), group)
    # A script shows what it prints, not its comments.
    script = path.startswith('/etc/update-motd.d/')
    for number, line in enumerate(text.splitlines(), 1):
        if lines_rule and not lines_rule.match(line):
            continue
        if script and line.lstrip().startswith('#'):
            continue
        if not SHOWN.search(line):
            continue
        if line.strip() in legal or (os_release or path.endswith('/os-release')) and \
                OS_RELEASE_ALLOWED.match(line):
            continue
        if os_release and kind in ('esp', 'boot') and LOADER_VERSION.match(line.strip()):
            continue
        findings.append((group, 'shown-name', f'{kind}:{path}:{number}', line.strip()[:160]))
    return findings


def boot_findings(image, packages):
    """The boot group: way-previewkernel's seam (kernels, boot entries, EFI signatures)."""
    findings = []
    for group, pattern in BOOT_RULES:
        for name in packages:
            if fnmatch.fnmatchcase(name, pattern):
                findings.append((group, 'package', name, pattern))
    for group, part, pattern in BOOT_PATHS:
        if part == 'esp':
            hits = [p for p in image.esp_paths() if fnmatch.fnmatchcase(p.lower(), pattern.lower())]
        else:
            hits = image.glob(part, pattern)
        findings += [(group, 'path', f'{part}:{hit}', pattern) for hit in hits]
    return findings


def check(raw):
    image = Image(raw)
    try:
        findings, kept = [], []
        packages = installed_packages(image)
        if not packages:
            findings.append(('identity', 'unreadable', '/var/lib/dpkg/status', 'no installed packages'))
        for group, pattern in PACKAGES:
            for name in packages:
                if not fnmatch.fnmatchcase(name, pattern):
                    continue
                users = [user for user in KEPT.get(name, ((), ''))[0] if user in packages]
                if users:
                    kept.append((group, name, pattern, users))
                else:
                    findings.append((group, 'package', name, pattern))
        for group, pattern in PATHS:
            findings += [(group, 'path', f'root:{hit}', pattern) for hit in image.glob('root', pattern)]
        seen = set()
        for group, pattern in SHOWN_FILES:
            for path in (image.glob('root', pattern) if '*' in pattern else [pattern]):
                if path in seen:
                    continue
                seen.add(path)
                if path.startswith('/etc/update-motd.d/') and not MOTD_RUN.match(path.rsplit('/', 1)[1]):
                    continue
                text = image.text('root', path)
                if text is not None:
                    findings += shown_findings(image, group, path, text)
        # The image must say who it is: os-release present and naming the brand.
        values = brand_conf.conf()
        release = image.text('root', '/etc/os-release') or ''
        if f'ID={values["ID"]}' not in release.splitlines():
            findings.append(('identity', 'os-release', 'root:/etc/os-release', f'ID is not {values["ID"]}'))
        logo = image.lookup('root', f'/usr/share/icons/hicolor/scalable/apps/{values["LOGO"]}.svg')
        if logo is None:
            findings.append(('brand', 'logo', 'root:/usr/share/icons/hicolor', f'{values["LOGO"]} icon missing'))
        # The boot menu as GRUB shows it, on the boot partition.
        for path in ('/grub/grub.cfg', '/grub/way-bios.cfg'):
            text = image.text('boot', path)
            if text is not None:
                menu = '\n'.join(line if re.match(r'\s*(menuentry|submenu)\b', line) else ''
                                 for line in text.splitlines())
                findings += shown_findings(image, 'identity', path, menu, 'boot')
        # A unified kernel image carries a copy of os-release that boot menus show: every PE file
        # on the EFI and boot partitions, wherever it is placed.
        for kind, path, data in pe_files(image):
            osrel = pe_section(data, b'.osrel')
            if osrel is not None:
                findings += shown_findings(image, 'identity', path,
                                           osrel.decode('utf-8', 'replace'), kind, True)
        for pattern in SOURCES:
            for path in (image.glob('root', pattern) if '*' in pattern else [pattern]):
                text = image.text('root', path)
                if text is not None:
                    findings += [('services', 'archive-source', f'root:{path}:{line}', entry)
                                 for line, entry in enabled_sources(path, text)]
        findings += boot_findings(image, packages)
        return findings, len(packages), kept
    finally:
        image.close()


# The bases whose marks these rules do not name yet, by the image's os-release ID: the check does
# not run on them (exit 3), it never passes them.
NOT_AIMED = {'debian': 'the image is built on the Debian base; the brand packages and this check\'s '
                       'lists name the default base\'s distributor and are re-aimed at Debian by unit '
                       'B6 way-debbrand, so the image may carry Debian\'s own marks until then'}


def image_base(raw):
    """The os-release ID of a Debian disk, in either of its layouts (the fresh root's, with a boot
    partition, or the earlier one without), or None for any other disk (which check() reads as
    before)."""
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
    return found[0] if found else ''


def private_raw(disk, scratch):
    """A raw copy of a qcow2 under local/, or the raw itself."""
    with open(disk, 'rb') as stream:
        magic = stream.read(4)
    if magic != b'QFI\xfb':
        return Path(disk), None
    raw = Path(scratch) / f'brand-check-{os.getpid()}.raw'
    subprocess.run(['qemu-img', 'convert', '-O', 'raw', '-S', '4k', str(disk), str(raw)], check=True)
    return raw, raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('disk')
    parser.add_argument('--enforce', default=','.join(GROUPS))
    parser.add_argument('--report', default='')
    parser.add_argument('--json')
    parser.add_argument('--builder', action='store_true',
                        help='enforce the landed groups (LANDED) and report the others')
    args = parser.parse_args(argv)
    if args.builder:
        args.enforce, args.report = ','.join(LANDED), ','.join(g for g in GROUPS if g not in LANDED)
    enforce = [g for g in args.enforce.split(',') if g]
    report = [g for g in args.report.split(',') if g]
    unknown = set(enforce + report) - set(GROUPS)
    if unknown or set(enforce) & set(report):
        raise SystemExit(f'brand-check: bad groups {sorted(unknown) or sorted(set(enforce) & set(report))}')
    scratch = Path(os.environ.get('TMPDIR', ROOT / 'local/tmp'))
    raw, temporary = private_raw(args.disk, scratch)
    try:
        base = image_base(raw)
        if base is not None:
            reason = NOT_AIMED.get(base)
            if reason is None:
                raise SystemExit(f'brand-check: a disk without a boot partition whose os-release ID is '
                                 f'{base!r}: no base this check knows')
            if args.json:
                Path(args.json).write_text(json.dumps({'verdict': 'not-run', 'base': base, 'reason': reason},
                                                      indent=2) + '\n')
            print(f'brand-check: NOT RUN ({reason})')
            return 3
        findings, count, kept = check(raw)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)
    failed = 0
    for group in GROUPS:
        mine = [f for f in findings if f[0] == group]
        mode = 'enforced' if group in enforce else 'reported' if group in report else 'skipped'
        if mode == 'skipped':
            continue
        print(f'brand-check {group} ({mode}): {len(mine)} finding(s)')
        for _g, rule, where, what in mine:
            print(f'  {rule} {where}: {what}')
        for _g, name, pattern, users in (k for k in kept if k[0] == group):
            print(f'  kept {name} ({pattern}): needed by {", ".join(users)}; {KEPT[name][1]}')
        failed += len(mine) if mode == 'enforced' else 0
    if args.json:
        Path(args.json).write_text(json.dumps(
            {'packages': count, 'enforced': enforce, 'reported': report,
             'findings': [dict(zip(('group', 'rule', 'where', 'what'), f)) for f in findings],
             'kept': [dict(zip(('group', 'package', 'pattern', 'needed_by'), k)) for k in kept]},
            indent=2) + '\n')
    verdict = 'FAIL' if failed else 'PASS'
    print(f'brand-check: {verdict} ({failed} enforced finding(s), {count} packages read)')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
