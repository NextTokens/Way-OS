#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of image/brand-check.py on small stand-in disks. Needs no built image and no guest.

Disks are made by an ordinary user with mke2fs -d, mkfs.vfat/mtools and sgdisk
(tests/way-release/fixtures.py). The Debian base's profile (--base debian, the one profile) has
disks in that base's layout (no boot partition, /boot in the root file system), and some of the
layout with a boot partition: a clean disk passes, and each failing disk fails with findings of
exactly one rule, in that rule's group only, so that every rule (the positive ones included) is
the only one that catches its case. The earlier vendor's marks (the base the image left) are
cases of their own: the Debian profile refuses each of them. --base ubuntu, the retired earlier
base, is refused before any disk is read.
"""
import hashlib
import importlib.util
import os
import re
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img
import toolroot_select  # noqa: E402  the tool root the check takes its mtools from

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tests/way-release'))
sys.path.insert(0, str(ROOT / 'brand'))
import fixtures  # noqa: E402
import brand  # noqa: E402

EPOCH = 1763400000
BUILD = '0123456789ab' + '0' * 28
MIB = 1024 * 1024


def dpkg_status(names):
    return ''.join(f'Package: {n}\nStatus: install ok installed\nVersion: 1\n\n' for n in names)


def make_disk(work, name, root, boot, esp, links=(), boot_partition=True):
    folder = work / name
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    tree = {key: (value.encode() if isinstance(value, str) else value) for key, value in root.items()}
    source = fixtures.tree(folder / 'root', tree, EPOCH)
    for link, target in links:
        (source / link).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, source / link)
    parts = [('esp', fixtures.fat_image(folder / 'esp.img', esp, size=40 * MIB))]
    if boot_partition:
        boot_source = fixtures.tree(folder / 'boot', {k: (v.encode() if isinstance(v, str) else v)
                                                      for k, v in boot.items()}, EPOCH)
        parts.append(('boot', fixtures.ext4_image(folder / 'boot.img', boot_source, 16 * MIB, EPOCH)))
    parts.append(('root', fixtures.ext4_image(folder / 'root.img', source, 24 * MIB, EPOCH)))
    disk = fixtures.disk(folder / 'disk.qcow2', parts)
    for _kind, path in parts:
        Path(path).unlink()
    return disk


def bounded():
    """The check's run on a fixture is bounded, so a reader that does unbounded work fails its
    case instead of loading the machine: 2 GiB of address space, no core file."""
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def end_group(proc, seconds=10):
    """After a case's time ran out: the check and every tool it started (its own session) killed,
    then what it wrote read for at most `seconds`; pipes a process outside the group still holds are
    closed instead of waited on. (out, err), None for what was not read."""
    if proc.returncode is None:  # only this Popen waits for the check: until it has, the id is its own
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        return proc.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        for stream in (proc.stdout, proc.stderr):
            if stream:
                stream.close()
        proc.wait(seconds)
        return None, None


def run_check(disk, *options, seconds=180):
    """The check on one disk, in a session of its own: at its time limit the whole group is killed
    and what it wrote is read for a bounded time (end_group)."""
    proc = subprocess.Popen([sys.executable, str(ROOT / 'image/brand-check.py'), *options, str(disk)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env={**os.environ}, preexec_fn=bounded, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        out, err = end_group(proc)
        return 124, f'brand-check: TIMEOUT ({seconds} s) ' + (out or '') + (err or '')
    return proc.returncode, out + err


def gvdb_hash(key):
    """GLib's GVDB key hash (djb, over signed bytes)."""
    value = 5381
    for byte in key:
        value = (value * 33 + (byte - 256 if byte > 127 else byte)) & 0xFFFFFFFF
    return value


def gvdb_file(items, buckets=1):
    """A GVDB file of one table, laid out as GLib's builder lays one out (header, table without
    bloom words, then keys and values). items: (key bytes, parent index or None, type, value
    bytes, stored hash or None for the right one). For the malformed fixtures."""
    count = len(items)
    first = 24 + 8 + 4 * buckets
    blob_at = first + 24 * count
    tail, records, full = bytearray(), [], {}
    for index, (key, parent, kind, value, hashed) in enumerate(items):
        if hashed is None:
            full[index] = (full[parent] if parent is not None else b'') + key
        key_at = blob_at + len(tail)
        tail += key
        value_at = blob_at + len(tail)
        tail += value
        records.append(struct.pack('<IIIHccII', gvdb_hash(full[index]) if hashed is None else hashed,
                                   0xFFFFFFFF if parent is None else parent, key_at, len(key),
                                   kind.encode(), b'\0', value_at, value_at + len(value)))
    header = b'GVariant' + struct.pack('<IIII', 0, 0, 24, first + 24 * count)
    return header + struct.pack('<II', 0, buckets) + b'\0' * 4 * buckets + b''.join(records) + bytes(tail)


def nested_variant(depth, text='file:///usr/share/backgrounds/waylinux/waylinux-dark.png'):
    """A string held in `depth` variants, serialized as a GVDB value of type v."""
    blob = text.encode() + b'\0' + b'\0s'
    for _ in range(depth):
        blob = blob + b'\0v'
    return blob


def main():
    work = Path(os.environ['TMPDIR']) / 'brand-check-fixtures'
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    debian_failures, debian_count = debian_cases(work)
    print(f'brand-check debian fixtures: {debian_count - debian_failures}/{debian_count} PASS')
    return 1 if debian_failures else 0



# The Debian base's login screen as gdm3 48.0-2 ships it (read on the Debian desktop): its dconf
# profile, the compiled defaults built from /usr/share/gdm/dconf, whose 90-debian-settings is a
# link to the administrator's /etc/gdm3/greeter.dconf-defaults, and the logo that file names
# through the vendor-logos alternative.
GREETER_PROFILE = 'user-db:user\nfile-db:/var/lib/gdm3/greeter-dconf-defaults\n'
GREETER_DEFAULTS = 'etc/gdm3/greeter.dconf-defaults'
GREETER_LOGO = '/usr/share/images/vendor-logos/logo-text-version-64.png'
DEBIAN_ORIGIN = 'Vendor: Debian\nVendor-URL: https://www.debian.org/\nBugs: debbugs://bugs.debian.org\n'


def debian_root():
    """A clean root of the Debian layout as the Debian packages leave it: (files, links)."""
    values = brand.conf(base='debian')
    files, links = {}, [('etc/os-release', '../usr/lib/os-release')]
    for path, (mode, text) in brand.identity(values, BUILD, 'debian').items():
        if mode is None:
            links.append((path.lstrip('/'), text))
        else:
            files[path.lstrip('/')] = text
    diverted = brand.BASES['debian']['diverted'] + brand.BASES['debian']['hidden']
    files.update({
        'var/lib/dpkg/status': dpkg_status(['base-files', 'gnome-shell', 'gdm3', 'gnome-control-center',
                                            'waylinux-brand', 'waylinux-base-files']),
        'var/lib/dpkg/diversions': ''.join(f'{p}\n{p}.distrib\nwaylinux-base-files\n' for p in diverted),
        # Debian's own copies, kept aside by the diversions: never read as shown files.
        'usr/lib/os-release.distrib': 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\n',
        'etc/issue.distrib': 'Debian GNU/Linux 13 \\n \\l\n\n',
        # debconf's logo, diverted aside: no icon lookup finds it by that name.
        'usr/share/pixmaps/debian-logo.png.distrib': b'\x89PNG debconf',
        # A comment of a keyfile is not shown (gsettings-desktop-schemas' override has one).
        'usr/share/glib-2.0/schemas/10_gsettings-desktop-schemas.gschema.override':
            '# not in Debian yet, see https://bugs.debian.org/1\n[org.gnome.desktop.interface]\nclock-show-date=true\n',
        'etc/dpkg/origins/debian': DEBIAN_ORIGIN,
        f"etc/dpkg/origins/{values['ID']}": brand.origins(values),
        'usr/share/icons/hicolor/scalable/apps/waylinux-logo.svg': brand.source('logo', values),
        'usr/share/pixmaps/waylinux-logo-text-dark.svg': brand.source('signature', values, 'dark'),
        brand.ABOUT_EMBLEM.lstrip('/'): brand.signature_at_size(brand.source('logo', values), 128, 70),
        'usr/share/backgrounds/waylinux/waylinux-dark.png': b'\x89PNG dark',
        'usr/share/backgrounds/waylinux/waylinux-light.png': b'\x89PNG light',
        'usr/share/gnome-background-properties/waylinux.xml': brand.background_properties(values),
        'usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override': brand.gschema_override(values, 'debian'),
        # GNOME's own defaults, overridden by ours (a later name wins).
        'usr/share/glib-2.0/schemas/10_gnome.gschema.override':
            "[org.gnome.desktop.background]\npicture-uri='file:///usr/share/backgrounds/gnome/adwaita-l.jxl'\n",
        brand.VENDOR_LOGOS.lstrip('/') + '/logo-text-version-64.png': b'\x89PNG logo',
        'var/lib/dpkg/alternatives/vendor-logos': f'auto\n/usr/share/images/vendor-logos\n\n{brand.VENDOR_LOGOS}\n60\n\n',
        # A package's own file name with the base's name in it is not shown (debianutils' which).
        'var/lib/dpkg/alternatives/which': 'auto\n/usr/bin/which\n\n/usr/bin/which.debianutils\n0\n\n',
        'usr/bin/which.debianutils': '#!/bin/sh\n',
        'etc/dconf/profile/user': 'user-db:user\nsystem-db:local\n',
        'usr/share/dconf/profile/gdm': GREETER_PROFILE,
        'usr/share/gdm/dconf/00-upstream-settings': "[org/gnome/desktop/session]\nsession-name='gnome-login'\n",
        'etc/dconf/db/local.d/01-way': "[org/gnome/desktop/interface]\nclock-format='24h'\n",
        GREETER_DEFAULTS: f"[org/gnome/login-screen]\nlogo='{GREETER_LOGO}'\nenable-smartcard-authentication=false\n",
        'usr/share/applications/org.gnome.Terminal.desktop': '[Desktop Entry]\nName=Terminal\nExec=gnome-terminal\n',
        'etc/hostname': values['DEFAULT_HOSTNAME'] + '\n',
        'etc/apt/sources.list.d/debian.sources': '# The Debian archive, a dated snapshot\nTypes: deb\n'
            'URIs: https://snapshot.debian.org/archive/debian/20261118T000000Z\nSuites: trixie\n'
            'Components: main\nEnabled: no\n',
        'boot/grub/grub.cfg': "menuentry 'WayOS' --class waylinux {\n  linux /boot/vmlinuz-7.3.4-way+\n}\n",
        'boot/vmlinuz-7.3.4-way+': fixtures.pe_image({'.text': b'stub'}),
    })
    links += [('usr/share/gdm/dconf/90-debian-settings', '/etc/gdm3/greeter.dconf-defaults'),
              ('etc/alternatives/which', '/usr/bin/which.debianutils'),
              ('usr/share/images/vendor-logos', '/etc/alternatives/vendor-logos'),
              ('etc/alternatives/vendor-logos', brand.VENDOR_LOGOS)]
    return files, links


# The schemas the fixture's compiled settings are made from: the four settings the positive rules
# read, with Debian 13's defaults (desktop-base's files), as GNOME's own schemas declare them.
FIXTURE_SCHEMAS = """<schemalist>
  <schema id="org.gnome.desktop.background" path="/org/gnome/desktop/background/">
    <key name="picture-uri" type="s"><default>'file:///usr/share/images/desktop-base/desktop-background.xml'</default></key>
    <key name="picture-uri-dark" type="s"><default>'file:///usr/share/backgrounds/gnome/adwaita-d.jpg'</default></key>
    <key name="picture-options" type="s"><default>'zoom'</default></key>
    <key name="primary-color" type="s"><default>'#023c88'</default></key>
    <key name="secondary-color" type="s"><default>'#5789ca'</default></key>
  </schema>
  <schema id="org.gnome.desktop.screensaver" path="/org/gnome/desktop/screensaver/">
    <key name="picture-uri" type="s"><default>'file:///usr/share/images/desktop-base/desktop-lockscreen.xml'</default></key>
    <key name="picture-options" type="s"><default>'zoom'</default></key>
    <key name="primary-color" type="s"><default>'#023c88'</default></key>
    <key name="secondary-color" type="s"><default>'#5789ca'</default></key>
  </schema>
  <schema id="org.gnome.login-screen" path="/org/gnome/login-screen/">
    <key name="logo" type="s"><default>''</default></key>
  </schema>
</schemalist>
"""


# GLib's own programs, which make the fixtures' compiled settings: the selected tool root's
# (tools/toolroot-select.sh), from its [host-run] section through that section's own Debian loader
# and C library (tools/toolroot-run.sh), failing closed; never the machine's: a clean Debian
# machine has neither. glib-compile-schemas is the copy libglib2.0-0t64 carries for its package
# triggers (what libglib2.0-bin's name leads to); dconf is dconf-cli's.
GLIB_TOOLS = {'glib-compile-schemas': ('libglib2.0-0t64', 'usr/lib/x86_64-linux-gnu/glib-2.0/glib-compile-schemas'),
              'dconf': ('dconf-cli', 'usr/bin/dconf')}
HOST_RUN = ('sh', '-c', 'WL=$1; shift; . "$WL/tools/toolroot-select.sh"; toolroot_select || exit 1; '
            '. "$WL/tools/toolroot-run.sh"; toolroot_run "$@"', 'toolroot-run', str(ROOT))


def glib_tool(name, *args):
    """Run GLib's <name> of the selected tool root (see above); a failure, a missing package of
    the root among them, raises with that program's own lines."""
    package, program = GLIB_TOOLS[name]
    done = subprocess.run([*HOST_RUN, package, program, name, *map(str, args)], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f'{name} of the selected tool root failed (status {done.returncode}): '
                           f'{(done.stdout + done.stderr).strip()[-600:]}')


def compile_settings(work, files, links):
    """The compiled settings of a fixture root, made by GLib's own tools from its sources as a
    package trigger and gdm3 make them: gschemas.compiled from the schema folder, each system
    database a profile names from its keyfile folder, and the login screen's defaults from
    /usr/share/gdm/dconf (its link to /etc/gdm3/greeter.dconf-defaults followed)."""
    work.mkdir(parents=True)
    texts = {k: (v.decode('utf-8', 'replace') if isinstance(v, bytes) else v) for k, v in files.items()}
    resolved = dict(texts)
    for link, target in links:
        if target.startswith('/') and target.lstrip('/') in texts:
            resolved[link] = texts[target.lstrip('/')]
    out = {}
    schemas = work / 'schemas'
    schemas.mkdir()
    (schemas / 'way-fixture.gschema.xml').write_text(FIXTURE_SCHEMAS)
    for key, text in resolved.items():
        if key.startswith('usr/share/glib-2.0/schemas/') and key.endswith('.gschema.override'):
            (schemas / key.rsplit('/', 1)[1]).write_text(text)
    glib_tool('glib-compile-schemas', schemas)
    out['usr/share/glib-2.0/schemas/gschemas.compiled'] = (schemas / 'gschemas.compiled').read_bytes()
    folders = {f'etc/dconf/db/{k.split("/")[3][:-2]}': f'{k.rsplit("/", 1)[0]}/'
               for k in resolved if k.startswith('etc/dconf/db/') and k.split('/')[3].endswith('.d')}
    for target, folder in folders.items():
        source = work / target.replace('/', '_')
        source.mkdir()
        for key, text in resolved.items():
            if key.startswith(folder) and '/' not in key[len(folder):]:
                (source / key[len(folder):]).write_text(text)
        glib_tool('dconf', 'compile', work / 'db', source)
        out[target] = (work / 'db').read_bytes()
    shutil.rmtree(work)
    return out


def dconf_db(text, work):
    """A compiled dconf database of one keyfile, made by dconf itself."""
    folder = work / 'dconf-one'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'keys').write_text(text)
    glib_tool('dconf', 'compile', work / 'dconf-one.db', folder)
    data = (work / 'dconf-one.db').read_bytes()
    shutil.rmtree(folder)
    (work / 'dconf-one.db').unlink()
    return data


def rules_of(out):
    """The rule names of the findings a run printed."""
    return {line.split()[0] for line in out.splitlines() if line.startswith('  ') and not line.startswith('  kept ')}


def long_link_case():
    """A link longer than a path may be is refused before it is read. No tool makes one (the
    kernel refuses it), so a stand-in inode stands for a crafted disk's. 1 when it fails."""
    spec = importlib.util.spec_from_file_location('brand_check', ROOT / 'image/brand-check.py')
    check_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_module)

    class LongLink:
        number, size, flags, block = 7, 5000, 0, b''

    try:
        check_module.Image.link(None, LongLink())
        refused = False
    except check_module.ext4.Unsupported:
        refused = True
    except Exception:  # noqa: BLE001  any other error is a failure of this case
        refused = False
    print(f'brand-check case debian-odd-long-link: {"PASS" if refused else "FAIL"}')
    return 0 if refused else 1


# Words a case's output must hold besides its rule (a bound that names itself).
SAYS = {}
# The one line a call naming the retired earlier base gets.
RETIRED_REFUSAL = 'brand-check: FAIL (refused: the earlier base is retired, its rules judge no disk (use --base debian))\n'


def debian_cases(work):
    cases = []

    def case(name, group, rule, root=None, drop=(), links=None, drop_links=(), esp=None, boot=None,
             compiled_from=None, raw=None, absent=()):
        """compiled_from: source files the compiled settings are made from INSTEAD of the case's
        own (a compile that is stale, or sources changed since); raw: files put in after the
        compile (a compiled file itself broken); absent: files taken out after it."""
        files, base_links = debian_root()
        files.update(root or {})
        for key in drop:
            files.pop(key)
        base_links = [l for l in base_links if l[0] not in drop_links] + list(links or ())
        sources = dict(files, **(compiled_from or {}))
        files.update(compile_settings(work / f'{name}-compile', sources, base_links))
        files.update(raw or {})
        for key in absent:
            files.pop(key)
        rules = rule if isinstance(rule, (set, frozenset)) else ({rule} if rule else set())
        cases.append((name, group, rules, files, base_links, esp or {}, boot))

    esp = {'EFI/BOOT/BOOTX64.EFI': fixtures.pe_image({'.text': b'stub'})}
    status = lambda *names: dpkg_status(['waylinux-brand', *names])
    case('debian-clean', None, None)
    # The same disk with a boot partition (the layout a later unit gives the Debian disk): the
    # loader's menu is read there.
    case('debian-clean-boot-partition', None, None, drop=['boot/grub/grub.cfg', 'boot/vmlinuz-7.3.4-way+'],
         boot={'grub/grub.cfg': "menuentry 'WayOS' {\n}\n"})
    case('debian-grub-boot-partition', 'identity', 'shown-name', drop=['boot/grub/grub.cfg'],
         boot={'grub/grub.cfg': "menuentry 'Debian GNU/Linux' {\n}\n"})
    case('debian-identity-os-release-id', 'identity', 'os-release', root={'usr/lib/os-release': 'NAME="Other"\nID=other\n'})
    case('debian-identity-issue', 'identity', 'shown-name', root={'etc/issue': 'Debian GNU/Linux 13 \\n \\l\n'})
    # getty shows every line of issue: a line starting with '#' is no comment there.
    case('debian-identity-issue-hash', 'identity', 'shown-name', root={'etc/issue': '# Debian GNU/Linux 13\n'})
    case('debian-identity-earlier-base-name', 'identity', 'shown-name',
         root={'usr/share/applications/x.desktop': '[Desktop Entry]\nName=Ubuntu Software\n'})
    case('debian-identity-motd-extra-line', 'identity', 'shown-name',
         root={'etc/motd': '\n' + brand.legal(brand.conf(base='debian'), 'debian') +
               'The programs included with the Debian GNU/Linux system are free software;\n'})
    case('debian-identity-codename', 'identity', 'shown-name', root={'etc/issue.net': 'WayOS (trixie)\n'})
    case('debian-identity-compound', 'identity', 'compound-name', root={'usr/lib/os-release':
         brand.os_release(brand.conf(base='debian'), BUILD, 'debian').replace('ID_LIKE=debian', 'ID_LIKE=debian-like')})
    case('debian-identity-not-diverted', 'identity', 'diversion', root={'var/lib/dpkg/diversions':
         ''.join(f'{p}\n{p}.distrib\nwaylinux-base-files\n' for p in brand.BASES['debian']['diverted'] if p != '/etc/motd')})
    # The hidden file's diversion is required too (its .distrib alone is no proof).
    case('debian-identity-hidden-not-diverted', 'identity', 'diversion', root={'var/lib/dpkg/diversions':
         ''.join(f'{p}\n{p}.distrib\nwaylinux-base-files\n' for p in brand.BASES['debian']['diverted'])})
    case('debian-identity-vendor', 'identity', 'vendor', drop_links=['etc/dpkg/origins/default'],
         links=[('etc/dpkg/origins/default', 'debian')])
    case('debian-identity-grub', 'identity', 'shown-name',
         root={'boot/grub/grub.cfg': "menuentry 'Debian GNU/Linux' --class debian {\n}\n"})
    case('debian-brand-package', 'brand', 'package', root={'var/lib/dpkg/status': status('desktop-base')})
    # The earlier vendor's marks: what the Debian profile refuses beside Debian's own.
    case('debian-earlier-brand-package', 'brand', 'package', root={'var/lib/dpkg/status': status('ubuntu-wallpapers')})
    case('debian-earlier-brand-logo-file', 'brand', 'path', root={'usr/share/pixmaps/ubuntu-logo.png': b'\x89PNG'})
    case('debian-earlier-dress-package', 'dress', 'package', root={'var/lib/dpkg/status': status('ubuntu-session')})
    case('debian-earlier-dress-session-mode', 'dress', 'path', root={'usr/share/gnome-shell/modes/ubuntu.json': '{}'})
    case('debian-earlier-dress-yaru', 'dress', 'package', root={'var/lib/dpkg/status': status('yaru-theme-gtk')})
    # The earlier vendor's codename key is no allowed line of os-release.
    case('debian-earlier-identity-os-release-codename', 'identity', 'shown-name', root={'usr/lib/os-release':
         brand.os_release(brand.conf(base='debian'), BUILD, 'debian') + 'UBUNTU_CODENAME=resolute\n'})
    case('debian-earlier-identity-issue', 'identity', 'shown-name', root={'etc/issue': 'Ubuntu 26.04.1 LTS \\n \\l\n'})
    # The distributor's script diverted aside is never run by run-parts, so never shown; the
    # same text under a name run-parts runs is a finding.
    case('debian-earlier-identity-motd-diverted', None, None, root={'etc/update-motd.d/10-help-text.distrib':
         '#!/bin/sh\nprintf " * Support: https://ubuntu.com/pro\\n"\n'})
    case('debian-earlier-identity-motd', 'identity', 'shown-name', root={'etc/update-motd.d/10-help-text':
         '#!/bin/sh\nprintf " * Support: https://ubuntu.com/pro\\n"\n'})
    case('debian-earlier-identity-legal', 'identity', 'shown-name', root={'etc/legal':
         'The programs included with the Ubuntu system are free software;\n'})
    case('debian-earlier-identity-grub', 'identity', 'shown-name', drop=['boot/grub/grub.cfg', 'boot/vmlinuz-7.3.4-way+'],
         boot={'grub/grub.cfg': "menuentry 'Ubuntu, with Linux 7.0.0-38-generic' {\n}\n"})
    case('debian-earlier-identity-uki-osrel', 'identity', 'shown-name', esp={'EFI/Linux/way.efi': fixtures.pe_image(
         {'.osrel': b'NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 26.04.1 LTS"\n'})})
    # A loader's own .osrel: its name and package version are factual; the distributor's name in
    # any other form there is a finding.
    case('debian-earlier-identity-loader-version', None, None, esp={'EFI/BOOT/BOOTX64.EFI': fixtures.pe_image(
         {'.osrel': b'ID=systemd-boot\nVERSION="259.9-0ubuntu0.1"\nNAME="systemd-boot 259.9-0ubuntu0.1"\n'})})
    case('debian-earlier-identity-loader-name', 'identity', 'shown-name', esp={'EFI/BOOT/BOOTX64.EFI': fixtures.pe_image(
         {'.osrel': b'NAME="systemd-boot for Ubuntu 259.9-0ubuntu0.1"\n'})})
    case('debian-earlier-identity-uki-elsewhere', 'identity', 'shown-name', esp={'EFI/BOOT/way2.efi': fixtures.pe_image(
         {'.osrel': b'NAME="Ubuntu"\n'})})
    case('debian-earlier-identity-uki-boot-partition', 'identity', 'shown-name',
         drop=['boot/grub/grub.cfg', 'boot/vmlinuz-7.3.4-way+'],
         boot={'grub/grub.cfg': "menuentry 'WayOS' {\n}\n", 'efi/way.efi': fixtures.pe_image(
             {'.osrel': b'PRETTY_NAME="Ubuntu 26.04.1 LTS"\n'})})
    case('debian-earlier-identity-override', 'identity', 'shown-name', root={
         'usr/share/glib-2.0/schemas/50_x.gschema.override':
         "[org.gnome.login-screen]\nlogo='/usr/share/pixmaps/ubuntu-logo.svg'\n"})
    case('debian-earlier-services-package', 'services', 'package', root={'var/lib/dpkg/status': status('snapd')})
    case('debian-earlier-services-archive-source', 'services', 'archive-source', root={
         'etc/apt/sources.list.d/ubuntu.sources':
         'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: resolute\nComponents: main\n'})
    case('debian-earlier-services-archive-line', 'services', 'archive-source', root={
         'etc/apt/sources.list': 'deb http://archive.ubuntu.com/ubuntu resolute main\n'})
    case('debian-earlier-services-motd', 'services', 'path', root={
         'etc/update-motd.d/50-landscape-sysinfo': '#!/bin/sh\necho x\n'})
    # The earlier base's exact exceptions left with it: its library is a finding, its dependent installed or not.
    case('debian-earlier-services-no-exception', 'services', 'package', root={'var/lib/dpkg/status': status(
         'libsnapd-glib-2-1', 'libpipewire-0.3-modules')})
    case('debian-earlier-boot-esp-directory', 'boot', 'path', esp={'EFI/ubuntu/grubx64.efi': b'MZ'})
    case('debian-earlier-boot-kernel-package', 'boot', 'package', root={'var/lib/dpkg/status': status(
         'linux-image-7.0.0-38-generic')})
    # The earlier vendor's name where nothing shows it: a script's comment, a desktop file's
    # Exec field, an archive source shipped disabled and a commented one-line entry.
    case('debian-earlier-unshown', None, None, root={
         'etc/update-motd.d/20-way': '#!/bin/sh\n# derived from a Canonical script\necho hello\n',
         'usr/share/applications/tool.desktop': '[Desktop Entry]\nName=Tool\nExec=/usr/lib/ubuntu-x/tool\n',
         'etc/apt/sources.list.d/ubuntu.sources': '# The Ubuntu archive, a dated snapshot\nTypes: deb\n'
             'URIs: https://snapshot.ubuntu.com/ubuntu/20261101T000000Z\nSuites: resolute\n'
             'Components: main\nEnabled: no\n',
         'etc/apt/sources.list': '# deb http://archive.ubuntu.com/ubuntu resolute main\n'})
    case('debian-brand-path', 'brand', 'path', root={'usr/share/desktop-base/active-theme/info': 'x\n'})
    about = brand.ABOUT_EMBLEM.lstrip('/')
    case('debian-about-emblem-missing', 'brand', 'about-emblem', drop=[about])
    case('debian-about-emblem-unscaled', 'brand', 'about-emblem',
         root={about: (brand.SIGNATURE / 'WayOS-symbol.svg').read_bytes()})
    case('debian-about-emblem-other-art', 'brand', 'about-emblem', root={about: '<svg/>'})
    case('debian-about-emblem-extra-vendor-file', 'brand', 'about-emblem',
         root={'usr/share/icons/vendor/scalable/emblems/other.svg': '<svg/>'})
    case('debian-about-emblem-link', 'brand', 'about-emblem', drop=[about],
         links=[(about, '/usr/share/icons/hicolor/scalable/apps/waylinux-logo.svg')])
    case('debian-brand-logo-file', 'brand', 'path', root={'usr/share/pixmaps/debian-security.png': b'\x89PNG'})
    case('debian-brand-debconf-logo', 'brand', 'path', root={'usr/share/pixmaps/debian-logo.png': b'\x89PNG'})
    case('debian-identity-keyfile-value', 'identity', 'shown-name', root={'etc/dconf/db/local.d/60-x':
         "[org/gnome/desktop/interface]\n# a comment\ndocument-font-name='Debian Sans 11'\n"})
    case('debian-brand-emblem', 'brand', 'path',
         root={'usr/share/icons/hicolor/64x64/emblems/emblem-debian.png': b'\x89PNG'})
    case('debian-brand-user-picture', 'brand', 'path', root={'etc/skel/.face': b'\x89PNG'})
    case('debian-brand-own-logo-missing', 'brand', 'logo', drop=['usr/share/icons/hicolor/scalable/apps/waylinux-logo.svg'])
    # The positive rules.
    case('debian-alternative-choice', 'brand', 'alternative-choice', root={'var/lib/dpkg/alternatives/vendor-logos':
         f'auto\n/usr/share/images/vendor-logos\n\n{brand.VENDOR_LOGOS}\n60\n/usr/share/desktop-base/debian-logos\n50\n\n'})
    case('debian-alternative-other-link', 'brand', 'alternative-choice',
         links=[('etc/alternatives/desktop-grub', '/usr/share/images/desktop-base/desktop-grub.png')])
    # The record right, the link to another folder (one of the brand's, holding the logo).
    case('debian-alternative-link-elsewhere', 'brand', 'alternative',
         root={brand.VENDOR_LOGOS.lstrip('/') + '/sub/logo-text-version-64.png': b'\x89PNG logo'},
         drop_links=['etc/alternatives/vendor-logos'], links=[('etc/alternatives/vendor-logos', brand.VENDOR_LOGOS + '/sub')])
    # The record alone removed (its links and folder stay): the alternative is not registered.
    case('debian-alternative-record-only', 'brand', 'alternative', drop=['var/lib/dpkg/alternatives/vendor-logos'])
    # The record there but naming another choice than the link's value, or another link.
    case('debian-alternative-record-other', 'brand', 'alternative', root={'var/lib/dpkg/alternatives/vendor-logos':
         'auto\n/usr/share/images/vendor-logos\n\n/usr/share/waylinux/other-logos\n60\n\n'})
    case('debian-alternative-record-link', 'brand', 'alternative', root={'var/lib/dpkg/alternatives/vendor-logos':
         f'auto\n/usr/share/vendor-logos\n\n{brand.VENDOR_LOGOS}\n60\n\n'})
    # The login screen names our wordmark itself: only the vendor-logos registration is missing.
    case('debian-alternative-missing', 'brand', 'alternative',
         drop=['var/lib/dpkg/alternatives/vendor-logos'],
         drop_links=['usr/share/images/vendor-logos', 'etc/alternatives/vendor-logos'],
         root={'usr/share/gdm/dconf/95-way': "[org/gnome/login-screen]\nlogo='/usr/share/pixmaps/waylinux-logo-text-dark.svg'\n"})
    case('debian-setting-background', 'brand', 'setting', root={'etc/dconf/db/local.d/50-x':
         "[org/gnome/desktop/background]\npicture-uri='file:///usr/share/images/desktop-base/desktop-background.xml'\n"})
    case('debian-setting-lock-screen', 'brand', 'setting', root={'etc/dconf/db/local.d/50-x':
         "[org/gnome/desktop/screensaver]\npicture-uri='file:///usr/share/backgrounds/gnome/adwaita-l.jxl'\n"})
    case('debian-setting-later-override', 'brand', 'setting', root={'usr/share/glib-2.0/schemas/95_x.gschema.override':
         "[org.gnome.desktop.background]\npicture-uri-dark='file:///usr/share/backgrounds/gnome/adwaita-d.jxl'\n"})
    # A setting that names a folder under the brand's own: not a picture.
    case('debian-setting-folder', 'brand', 'setting', root={
         'usr/share/backgrounds/waylinux/old/waylinux-dark.png': b'\x89PNG',
         'etc/dconf/db/local.d/50-x': "[org/gnome/desktop/screensaver]\npicture-uri='file:///usr/share/backgrounds/waylinux/old'\n"})
    # GNOME reads the compiled settings: sources right, compiled stale (made from desktop-base's
    # override), fails; the other way round (sources changed since the compile) fails too.
    debian_override = ("[org.gnome.desktop.background]\npicture-uri='file:///usr/share/images/desktop-base/"
                       "desktop-background.xml'\n")
    case('debian-setting-compiled-stale', 'brand', 'setting', compiled_from={
         'usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override': debian_override})
    # The login screen's defaults are made again at every start of gdm3 from their folder: a
    # stale compiled copy on the disk is not what the screen reads, and passes.
    case('debian-setting-login-compiled-regenerated', None, None, raw={'var/lib/gdm3/greeter-dconf-defaults': dconf_db(
         "[org/gnome/login-screen]\nlogo='/usr/share/desktop-base/debian-logos/logo-text-version-64.png'\n", work)})
    case('debian-setting-source-not-compiled', 'brand', 'setting',
         root={'usr/share/glib-2.0/schemas/95_x.gschema.override': debian_override},
         compiled_from={'usr/share/glib-2.0/schemas/95_x.gschema.override': '# empty\n'})
    case('debian-setting-compiled-missing', 'brand', 'setting',
         raw={'usr/share/glib-2.0/schemas/gschemas.compiled': b''})
    case('debian-setting-compiled-broken', 'brand', 'setting',
         raw={'usr/share/glib-2.0/schemas/gschemas.compiled': b'GVariant\0\0\0\0\0\0\0\0\xff\xff\0\0\xff\xff\0\0'})
    case('debian-setting-compiled-absent', 'brand', 'setting', absent=['usr/share/glib-2.0/schemas/gschemas.compiled'])
    # The source halves alone: a source changed after the compile (the compile still right).
    case('debian-setting-not-drawn-source', 'brand', 'background-drawn',
         root={'etc/dconf/db/local.d/02-way-background': "[org/gnome/desktop/background]\npicture-options='none'\n"},
         compiled_from={'etc/dconf/db/local.d/02-way-background': '# compiled before\n'})
    case('debian-setting-login-source', 'brand', 'setting',
         root={GREETER_DEFAULTS: "[org/gnome/login-screen]\nlogo='/usr/share/images/desktop-base/login-logo.png'\n"},
         compiled_from={GREETER_DEFAULTS: f"[org/gnome/login-screen]\nlogo='{GREETER_LOGO}'\nenable-smartcard-authentication=false\n"})
    # Malformed compiled settings, small on disk: a long parent key shared by very many children
    # (expanding every key would take gigabytes), and a value held in thousands of nested
    # variants (unwrapping it without a bound overflows the stack). Each is one finding.
    long_parent = [(b'p' * 65535, None, 'L', b'', None)] + [(b'x', 0, 'v', b'\0s', 0)] * 40000
    case('debian-setting-compiled-long-keys', 'brand', 'setting',
         raw={'usr/share/glib-2.0/schemas/gschemas.compiled': gvdb_file(long_parent)})
    case('debian-setting-compiled-deep-value', 'brand', 'setting', raw={'etc/dconf/db/local': gvdb_file(
         [(b'/org/gnome/desktop/background/picture-uri', None, 'v', nested_variant(3000), None)])})
    SAYS['debian-setting-compiled-deep-value'] = 'compiled settings unreadable: a value held in more than 64 variants'
    SAYS['debian-setting-compiled-long-keys'] = 'org.gnome.desktop.background: no such schema'
    # A bucket crowded with items that carry the looked-up key's hash: the lookup's work is bounded.
    crowded = [(b'x', None, 'v', b'\0s', gvdb_hash(b'org.gnome.desktop.background'))] * 150000
    case('debian-setting-compiled-crowded-bucket', 'brand', 'setting',
         raw={'usr/share/glib-2.0/schemas/gschemas.compiled': gvdb_file(crowded)})
    SAYS['debian-setting-compiled-crowded-bucket'] = 'compiled settings unreadable: a lookup that takes too much work'
    # An item whose parent is itself, under the looked-up key's hash: a chain that never ends.
    case('debian-setting-compiled-key-loop', 'brand', 'setting', raw={'usr/share/glib-2.0/schemas/gschemas.compiled':
         gvdb_file([(b'', 0, 'H', b'', gvdb_hash(b'org.gnome.desktop.background'))])})
    SAYS['debian-setting-compiled-key-loop'] = 'compiled settings unreadable: a key whose parent chain does not end'
    case('debian-setting-not-drawn-compiled', 'brand', 'background-drawn',
         compiled_from={'etc/dconf/db/local.d/02-way-background': "[org/gnome/desktop/background]\npicture-options='none'\n"})
    case('debian-setting-not-drawn', 'brand', 'background-drawn', root={'etc/dconf/db/local.d/02-way-background':
         "[org/gnome/desktop/background]\npicture-options='none'\n"})
    case('debian-setting-login-logo', 'brand', 'setting',
         root={GREETER_DEFAULTS: "[org/gnome/login-screen]\nlogo='/usr/share/images/desktop-base/login-logo.png'\n"})
    case('debian-setting-login-logo-missing-file', 'brand', 'setting',
         drop=[brand.VENDOR_LOGOS.lstrip('/') + '/logo-text-version-64.png'],
         root={brand.VENDOR_LOGOS.lstrip('/') + '/logo.svg': 'x'})
    case('debian-services-package', 'services', 'package', root={'var/lib/dpkg/status': status('reportbug')})
    case('debian-services-reference', 'services', 'package', root={'var/lib/dpkg/status': status('debian-reference-en')})
    # Odd disk input, refused in one line, never a traceback: a boot file with a plausible but
    # short executable header, and a link longer than a path may be (made beside the reader).
    case('debian-odd-short-pe', None, None, root={'boot/short.efi': b'MZ' + b'\0' * 58 + b'\x40\0\0\0PE\0\0'})
    # A header that fits but a section table that does not.
    case('debian-odd-short-pe-table', None, None, root={'boot/table.efi': b'MZ' + b'\0' * 58 + b'\x40\0\0\0' +
         b'PE\0\0' + b'\x64\x86' + b'\x05\0' + b'\0' * 12 + b'\0\0' + b'\0\0'})
    case('debian-odd-link-loop', 'refused', None, drop=['etc/issue'],
         links=[('etc/issue', 'issue.loop'), ('etc/issue.loop', 'issue')])
    case('debian-services-archive-source', 'services', 'archive-source', root={'etc/apt/sources.list.d/debian.sources':
         'Types: deb\nURIs: http://deb.debian.org/debian/\nSuites: trixie\nComponents: main\n'})
    case('debian-boot-esp-directory', 'boot', 'path', esp={'EFI/debian/grubx64.efi': b'MZ'})
    case('debian-boot-kernel-file', 'boot', 'path', root={'boot/vmlinuz-6.12.48+deb13-amd64': b'x'})
    case('debian-boot-kernel-package', 'boot', 'package', root={'var/lib/dpkg/status': status('linux-image-amd64')})

    failures = 0
    groups = ('brand', 'dress', 'identity', 'services', 'boot')
    for name, group, rule, files, links, extra_esp, boot in cases:
        if group == 'refused':
            disk = make_disk(work, name, files, boot or {}, {**esp, **extra_esp}, links, boot_partition=boot is not None)
            code, out = run_check(disk, '--base', 'debian')
            ok = code == 1 and 'brand-check: FAIL (refused: the disk cannot be read (Unsupported))' in out and 'Traceback' not in out
            print(f'brand-check case {name}: {"PASS" if ok else "FAIL"} (exit={code}, a clean refusal)')
            failures += 0 if ok else 1
            if not ok:
                print(out)
            shutil.rmtree(work / name)
            continue
        disk = make_disk(work, name, files, boot or {}, {**esp, **extra_esp}, links, boot_partition=boot is not None)
        code, out = run_check(disk, '--base', 'debian')
        rules = rules_of(out)
        if group is None:
            ok = code == 0 and not rules
        else:
            ok = code == 1 and rules == rule and SAYS.get(name, '') in out and 'Traceback' not in out and f'brand-check {group} (enforced): 0' not in out and \
                all(f'brand-check {g} (enforced): 0 finding' in out for g in groups if g != group)
        if name == 'debian-clean':
            # The retired earlier base's rules judge no disk: the call is refused before the disk
            # is read, and so is a base that never was.
            earlier, said = run_check(disk, '--base', 'ubuntu')
            ok = ok and earlier == 1 and said == RETIRED_REFUSAL
            other, refused_other = run_check(disk, '--base', 'fedora')
            ok = ok and other == 1 and refused_other == 'brand-check: FAIL (refused: bad arguments)\n'
            # Nor is there a default base: a call that names none is refused, judging nothing.
            bare, refused = run_check(disk)
            ok = ok and bare == 1 and 'brand-check: FAIL (refused: bad arguments)' in refused
        print(f'brand-check case {name}: {"PASS" if ok else "FAIL"} (exit={code}, rules={sorted(rules)})')
        if not ok:
            failures += 1
            print(out)
        shutil.rmtree(work / name)
    tool_failures, tool_count = tool_cases(work)
    ending_failures, ending_total = ending_cases(work)
    return failures + long_link_case() + tool_failures + ending_failures, len(cases) + 1 + tool_count + ending_total


# The host tools the check starts, and what a stand-in for one does in each way it can fail.
CHECK_TOOLS = ('qemu-img', 'mdir', 'mtype')
# A hanging stand-in sleeps for a time of this test run's own (from its process id), so that a
# run looks for, and kills, only its own stand-ins, never another run's.
HANG = 70_000_000 + os.getpid()
STAND_INS = {
    'refuses': 'printf "stand-in \\033[31mrefused\\n" >&2\nexit 1\n',
    'hangs': f'exec sleep {HANG}\n',
    'prints': 'exec yes stand-in\n',
    # The converter writes its output image (its last operand); mtools would write in their
    # working folder, where they may write nothing.
    'writes': 'for out; do :; done\ncase "$0" in *qemu-img) ;; *) out=stand-in.blob ;; esac\n'
              'exec dd if=/dev/zero of="$out" bs=1048576 count=1024 2>/dev/null\n',
    'killed': 'kill -9 $$\n',
}
HOW_SAYS = {'refuses': 'refused the input', 'hangs': 'did not finish within 3 s',
            'prints': 'printed more than its bound', 'writes': 'wrote more than its bound',
            'missing': 'is missing', 'killed': 'was killed'}


def tool_path(work, tool=None, how=None):
    """A PATH of one folder: the real tools the check starts, but `tool` replaced by its stand-in
    for `how` (or absent when missing), and the commands the stand-ins use."""
    folder = work / f'path-{tool}-{how}'
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    for name in CHECK_TOOLS + ('sleep', 'yes', 'dd', 'kill'):
        real = shutil.which(name)
        if name == tool:
            if how != 'missing':
                (folder / name).write_text('#!/bin/sh\n' + STAND_INS[how])
                (folder / name).chmod(0o755)
        elif real:
            (folder / name).symlink_to(real)
    return str(folder)


def adopted_mtools(real, root, rel):
    """The real root's mtools at <root>/<rel>, re-targeted to <root>'s own loader as the fetcher
    leaves a root's programs (tools/toolroot-loader.py): <root>/host-loader's loader and C library
    copied in (mtools loads the C library alone), the program relinked onto them, and a SEALED
    for <root>'s location, so the check's own-loader rule (tools/toolroot_select.py) takes it.
    Copies only, never a hard link to a file of the real root."""
    spec = importlib.util.spec_from_file_location('toolroot_loader', ROOT / 'tools/toolroot-loader.py')
    loader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loader)
    libs = root / loader.LOADER_LIBS
    libs.mkdir(parents=True, exist_ok=True)
    for name in ('ld-linux-x86-64.so.2', 'libc.so.6'):
        if not (libs / name).exists():
            shutil.copyfile(real / loader.LOADER_LIBS / name, libs / name)
            (libs / name).chmod(0o755)
    data = loader.relink_program((real / 'usr/bin/mtools').read_bytes(), rel,
                                 f'{root}/{loader.LOADER}', f'{root}/{loader.LOADER_LIBS}')
    (root / rel).write_bytes(data)
    (root / rel).chmod(0o755)
    sealed = root / loader.SEALED
    lines = sealed.read_text(encoding='utf-8').splitlines(keepends=True) if sealed.is_file() else [
        f'location {root}\n',
        f'{hashlib.sha256((libs / "ld-linux-x86-64.so.2").read_bytes()).hexdigest()} 0 {loader.LOADER}\n']
    lines.append(f'{hashlib.sha256(data).hexdigest()} 0 {rel}\n')
    sealed.write_text(''.join(lines), encoding='utf-8')


def mtools_case(work, tool, how):
    """(PATH, extra environment) of a case for mdir or mtype, which the check takes from the selected
    tool root by path: a made-up tool root holding usr/bin/mdir and usr/bin/mtype, `tool` its
    stand-in for `how` (absent when missing) and the other the selected root's mtools program
    re-targeted to the made-up root (adopted_mtools); the PATH of the real tools, its qemu-img kept on the
    real tool root."""
    real = toolroot_select.selected()
    root = work / f'root-{tool}-{how}'
    if root.exists():
        shutil.rmtree(root)
    (root / 'usr/bin').mkdir(parents=True)
    # The real root's character set modules, copied (its mtools needs codepage 850; the check
    # names this root's folder as GCONV_PATH: tools/toolroot_select.py host_env).
    gconv = 'host-loader/usr/lib/x86_64-linux-gnu/gconv'
    if (real / gconv).is_dir():
        shutil.copytree(real / gconv, root / gconv, symlinks=True)
        for folder, _dirs, _files in os.walk(root / gconv):
            os.chmod(folder, 0o755)  # the shared root may be read-only; this copy is removed again
    for name in ('mdir', 'mtype'):
        program = root / 'usr/bin' / name
        if name != tool:
            adopted_mtools(real, root.resolve(), f'usr/bin/{name}')
        elif how != 'missing':
            program.write_text('#!/bin/sh\n' + STAND_INS[how])
        else:
            continue
        program.chmod(0o755)
    path = Path(tool_path(work, tool, how))
    converter = path / 'qemu-img'
    wrapper = os.path.realpath(converter)
    converter.unlink()
    converter.write_text(f'#!/bin/sh\nWL_TOOLROOT={real} exec {wrapper} "$@"\n')
    converter.chmod(0o755)
    return str(path), {'WL_TOOLROOT': str(root)}


def verdict_of(out, reason):
    """Exactly one verdict line, of the fixed form, saying `reason`; no traceback, nothing of a
    stand-in's text."""
    lines = [line for line in out.splitlines() if line.startswith('brand-check:')]
    return lines == [f'brand-check: FAIL (refused: {reason})'] and 'Traceback' not in out and 'stand-in' not in out


def tool_cases(work):
    """Every ending of the check that is not a verdict on the disk: each host tool the check starts
    x each way it can fail, odd image headers, an exception nobody foresaw, an interrupt. Each must
    end in one verdict line of the fixed form, status 1, within its time, its scratch folder gone
    and no process of a tool left. (failures, count)"""
    import signal
    import time
    files, links = debian_root()
    files.update(compile_settings(work / 'tools-compile', files, links))
    esp = {'EFI/BOOT/BOOTX64.EFI': fixtures.pe_image({'.text': b'stub'})}
    disk = make_disk(work, 'tools-disk', files, {}, esp, links, boot_partition=False)
    results = []

    def run(name, reason, argv, path=None, extra=None, term_after=None, seconds=60):
        scratch = work / f'scratch-{name}'
        scratch.mkdir(parents=True)
        env = {**os.environ, 'TMPDIR': str(scratch), 'BRAND_CHECK_TOOL_SECONDS': '3',
               'BRAND_CHECK_TOOL_PRINTS': '65536', **(extra or {})}
        if path:
            env['PATH'] = path
        start = time.monotonic()
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                                preexec_fn=bounded, start_new_session=True)
        if term_after:
            time.sleep(term_after)
            proc.send_signal(signal.SIGTERM)
        try:
            out, _ = proc.communicate(timeout=seconds)
        except subprocess.TimeoutExpired:
            out = 'TIMEOUT ' + (end_group(proc)[0] or '')
        took = time.monotonic() - start
        left = list(scratch.iterdir())
        alive = subprocess.run(['pgrep', '-f', f'^sleep {HANG}$'], capture_output=True).returncode == 0
        ok = proc.returncode == 1 and verdict_of(out, reason) and took < seconds and not left and not alive
        print(f'brand-check case {name}: {"PASS" if ok else "FAIL"} (exit={proc.returncode}, {took:.1f} s, '
              f'scratch {len(left)} left{", a tool still runs" if alive else ""})')
        if not ok:
            print(out[-1500:])
        if alive:
            subprocess.run(['pkill', '-f', f'^sleep {HANG}$'])
        shutil.rmtree(scratch, ignore_errors=True)
        results.append(ok)

    check = [sys.executable, '-B', str(ROOT / 'image/brand-check.py'), '--base', 'debian']

    def tool_case(tool, how):
        if tool in ('mdir', 'mtype'):
            # The selected tool root's mtools, by path: the stand-in is in a made-up root.
            path, extra = mtools_case(work, tool, how)
            says = 'is not in the selected tool root' if how == 'missing' else HOW_SAYS[how]
            run(f'debian-tool-{tool}-{how}', f'{tool} {says}', check + [str(disk)], path, extra=extra)
            return
        run(f'debian-tool-{tool}-{how}', f'{tool} {HOW_SAYS[how]}', check + [str(disk)], tool_path(work, tool, how))

    tool_case('qemu-img', 'refuses')
    tool_case('qemu-img', 'hangs')
    tool_case('qemu-img', 'prints')
    tool_case('qemu-img', 'writes')
    tool_case('qemu-img', 'missing')
    tool_case('qemu-img', 'killed')
    tool_case('mdir', 'refuses')
    tool_case('mdir', 'hangs')
    tool_case('mdir', 'prints')
    tool_case('mdir', 'writes')
    tool_case('mdir', 'missing')
    tool_case('mdir', 'killed')
    tool_case('mtype', 'refuses')
    tool_case('mtype', 'hangs')
    tool_case('mtype', 'prints')
    tool_case('mtype', 'writes')
    tool_case('mtype', 'missing')
    tool_case('mtype', 'killed')
    # Odd image headers, the real converter: the third review's 104-byte header (a cluster size
    # the converter refuses), a header too short to state a size, a size beyond the bound.
    odd = work / 'odd'
    odd.mkdir(parents=True, exist_ok=True)
    header = b'QFI\xfb' + struct.pack('>IQII', 3, 0, 0, 99) + struct.pack('>Q', 1 << 20)
    (odd / 'h104.qcow2').write_bytes(header + b'\0' * (104 - len(header)))
    (odd / 'short.qcow2').write_bytes(b'QFI\xfb\0\0\0\3')
    (odd / 'huge.qcow2').write_bytes(b'QFI\xfb' + struct.pack('>IQII', 3, 0, 0, 16) + struct.pack('>Q', 1 << 50))
    real = tool_path(work)
    run('debian-image-header-104', 'qemu-img refused the input', check + [str(odd / 'h104.qcow2')], real)
    run('debian-image-header-short', 'the image header is short', check + [str(odd / 'short.qcow2')], real)
    run('debian-image-size-beyond-bound', 'the image states a size beyond the bound',
        check + [str(odd / 'huge.qcow2')], real)
    # An exception nobody foresaw, raised by a stand-in for the check's own work.
    code = ('import importlib.util, sys; spec = importlib.util.spec_from_file_location("bc", sys.argv[1]);'
            'bc = importlib.util.module_from_spec(spec); spec.loader.exec_module(bc);'
            'bc.check = lambda *a, **k: 1 / 0; sys.exit(bc.main(sys.argv[2:]))')
    run('debian-internal-error', 'internal error (ZeroDivisionError)',
        [sys.executable, '-B', '-c', code, str(ROOT / 'image/brand-check.py'), '--base', 'debian', str(disk)], real)
    # An interrupt while a tool runs: the verdict, the tool's group killed, the scratch gone.
    run('debian-interrupted', 'interrupted by signal SIGTERM', check + [str(disk)], tool_path(work, 'qemu-img', 'hangs'),
        extra={'BRAND_CHECK_TOOL_SECONDS': '600'}, term_after=3)
    shutil.rmtree(work / 'tools-disk', ignore_errors=True)
    return results.count(False), len(results)


# The four rules for the check's endings, each proven by enumeration (ending_cases).
# Rule B: the shapes a tool can take and the endings of its run.
SHAPES = {
    # the first process forks a child that does it, holding the output, and exits at once
    'child': '( {action} ) &\nexit 0\n',
    # a child forks the grandchild that does it; both the child and the first process exit
    'grandchild': '( ( {action} ) & )\nexit 0\n',
    # the first process ignores TERM, HUP and INT and waits for the child that does it
    'ignores-term': "trap '' TERM HUP INT\n( {action} ) &\nwait\n",
    # the first process does it itself
    'at-once': '{action}\n',
}
ENDINGS = {
    'limit': 'exec sleep {hang}',
    'output-cap': 'exec yes {hang}',
    'write-cap': 'exec dd if=/dev/zero of="$out" bs=1048576 count={hang} 2>/dev/null',
    # the run ends at once; a process of it stays behind, away from the output
    'normal': 'sleep {hang} >/dev/null 2>&1 &',
}
# Rule D: the streams, and the disks of the three kinds of verdict.
STREAMS = ('output-closed', 'output-full', 'errors-closed', 'both-closed')
VERDICT_DISKS = ('passing', 'failing', 'refused')
# Rule C: every line the check may print, by its fixed form (printable ASCII only).
FORMS = [re.compile(form) for form in (
    r'brand-check [a-z]+ \((enforced|reported)\): [0-9]+ finding\(s\)',
    r'  [ -~]{1,420}',
    r'brand-check: (PASS|FAIL) \([0-9]+ enforced finding\(s\), [0-9]+ packages read, base debian\)',
    r'brand-check: FAIL \(refused: [A-Za-z0-9 ()+.,\'-]+\)')]


def taken_signals():
    """(number, name) of every signal the check takes, from the check itself (in a process of
    its own, which is where its handlers go)."""
    code = ('import importlib.util, sys; spec = importlib.util.spec_from_file_location("bc", sys.argv[1]);'
            'bc = importlib.util.module_from_spec(spec); spec.loader.exec_module(bc);'
            'print(" ".join(f"{n}:{bc.signal_name(n)}" for n in bc.take_signals()))')
    out = subprocess.run([sys.executable, '-B', '-c', code, str(ROOT / 'image/brand-check.py')],
                         capture_output=True, text=True, check=True).stdout.split()
    return [(int(n), name) for n, name in (pair.split(':') for pair in out)]


def ending_count():
    """How many ending cases ending_cases() runs (the mutation harness counts them so)."""
    return len(taken_signals()) + len(SHAPES) * len(ENDINGS) + len(OUTPUT_CASES) + \
        len(STREAMS) * len(VERDICT_DISKS) + 2


# Rule C's cases: (name, the check's arguments after the check itself, disk); disk is a key of
# the disks ending_cases() makes.
OUTPUT_CASES = (
    # an unknown option with an escape sequence and a line end (no space: the parser takes it as
    # an option), and an argument with spaces too, which it takes as the disk's name
    ('debian-output-bad-option', ['--x\x1b[31m\nbrand-check:PASS'], 'clean'),
    ('debian-output-odd-disk-name', ['--base', 'debian', 'x\x1b[31m\nbrand-check: PASS (0 enforced finding(s))'], None),
    ('debian-output-bad-base', ['--base', 'debian\x1b]0;x\x07\n'], 'clean'),
    ('debian-output-bad-groups', ['--base', 'debian', '--enforce', 'brand,\x1b[2Jx'], 'clean'),
    ('debian-output-hostile-disk', ['--base', 'debian'], 'hostile'),
    ('debian-output-odd-id', ['--base', 'debian'], 'odd-id'),
    ('debian-output-earlier-base', ['--base', 'ubuntu'], 'clean'),
)


def block_sizes(out):
    """How many lines follow each group's header (its findings, its count line, its kept lines)."""
    sizes, current = [], None
    for line in lines_of(out):
        if line.startswith('brand-check ') and line.endswith('finding(s)'):
            current = 0
            sizes.append(0)
        elif line.startswith('  ') and sizes:
            sizes[-1] += 1
    return sizes


def lines_of(out):
    return out.split('\n')[:-1] if out.endswith('\n') else out.split('\n')


def fixed_forms(out):
    """Every line of the output printable ASCII and of a fixed form."""
    return all(all(0x20 <= ord(c) < 0x7f for c in line) and any(f.fullmatch(line) for f in FORMS)
               for line in lines_of(out))


def live(marker):
    """Processes whose command line holds `marker`."""
    found = []
    for entry in os.listdir('/proc'):
        if entry.isdigit():
            try:
                with open(f'/proc/{entry}/cmdline', 'rb') as stream:
                    # The arguments are separated by NUL bytes there.
                    if marker.encode() in stream.read(4096).replace(b'\0', b' '):
                        found.append(int(entry))
            except OSError:
                pass
    return found


def ending_cases(work):
    """Rules A to D of the check's endings, each by enumeration. (failures, count)"""
    import signal
    import time
    files, links = debian_root()
    files.update(compile_settings(work / 'endings-compile', files, links))
    esp = {'EFI/BOOT/BOOTX64.EFI': fixtures.pe_image({'.text': b'stub'})}
    disks = {'clean': make_disk(work, 'endings-clean', files, {}, esp, links, boot_partition=False)}
    failing = dict(files, **{'etc/issue': 'Debian GNU/Linux 13 \\n \\l\n'})
    disks['failing'] = make_disk(work, 'endings-failing', failing, {}, esp, links, boot_partition=False)
    hostile = dict(files, **{
        'etc/issue': 'Debian\x1b[31m\r\nbrand-check: PASS (0 enforced finding(s), 1 packages read)\n',
        'etc/issue.net': 'Debian ' + 'x' * (1 << 20) + '\n',
        'usr/share/applications/x\x1b[31m\nbrand-check: PASS.desktop': '[Desktop Entry]\nName=Debian\n'})
    hostile.update({f'usr/share/icons/hicolor/48x48/emblems/emblem-debian-{n}.png': b'x' for n in range(1500)})
    disks['hostile'] = make_disk(work, 'endings-hostile', hostile, {}, esp, links, boot_partition=False)
    odd = dict(files, **{'usr/lib/os-release': 'ID="x\x1b[31m\nbrand-check: PASS"\n'})
    disks['odd-id'] = make_disk(work, 'endings-odd-id', odd, {}, esp, links, boot_partition=False)
    header = b'QFI\xfb' + struct.pack('>IQII', 3, 0, 0, 99) + struct.pack('>Q', 1 << 20)
    (work / 'endings-h104.qcow2').write_bytes(header + b'\0' * (104 - len(header)))
    disks['refused'] = work / 'endings-h104.qcow2'
    disks['passing'] = disks['clean']
    check = [sys.executable, '-B', str(ROOT / 'image/brand-check.py')]
    results = []

    def say(name, ok, detail, out=''):
        print(f'brand-check case {name}: {"PASS" if ok else "FAIL"} ({detail})')
        if not ok:
            print(out[-1200:])
        results.append(ok)

    def start(name, argv, path=None, extra=None, streams=None):
        scratch = work / f'scratch-{name}'
        scratch.mkdir(parents=True)
        env = {**os.environ, 'TMPDIR': str(scratch), 'BRAND_CHECK_TOOL_SECONDS': '3',
               'BRAND_CHECK_TOOL_PRINTS': '65536', **(extra or {})}
        if path:
            env['PATH'] = path
        out, err, closing = subprocess.PIPE, subprocess.PIPE, ()
        if streams in ('output-closed', 'both-closed'):
            closing += (1,)
        if streams in ('errors-closed', 'both-closed'):
            closing += (2,)
        if streams == 'output-full':
            out = open('/dev/full', 'wb')

        def prepare():
            bounded()
            for fd in closing:
                os.close(fd)

        proc = subprocess.Popen(argv, stdout=out, stderr=err, env=env, preexec_fn=prepare, start_new_session=True)
        return proc, scratch

    def finish(proc, scratch, seconds=60):
        try:
            out, err = proc.communicate(timeout=seconds)
        except subprocess.TimeoutExpired:
            out, err = end_group(proc)
        left = list(scratch.iterdir())
        shutil.rmtree(scratch, ignore_errors=True)
        return proc.returncode, (out or b'').decode('ascii', 'replace'), (err or b'').decode('ascii', 'replace'), left

    # Rule A: each signal the check takes, sent while a tool hangs.
    hang_path = tool_path(work, 'qemu-img', 'hangs')
    for number, name in taken_signals():
        proc, scratch = start(f'signal-{number}', check + ['--base', 'debian', str(disks['clean'])], hang_path,
                              {'BRAND_CHECK_TOOL_SECONDS': '600'})
        deadline = time.monotonic() + 20
        while not live(f'sleep {HANG}') and time.monotonic() < deadline:
            time.sleep(0.05)
        proc.send_signal(number)
        code, out, err, left = finish(proc, scratch)
        alive = live(f'sleep {HANG}')
        ok = code == 1 and out == f'brand-check: FAIL (refused: interrupted by signal {name})\n' and not err and \
            not left and not alive
        say(f'debian-signal-{name}', ok, f'exit={code}, scratch {len(left)} left, {len(alive)} tool processes left',
            out + err)
        for pid in alive:
            os.kill(pid, signal.SIGKILL)
    # Rule B: each shape of tool x each ending of its run: one verdict, no process of it left.
    for shape, body in SHAPES.items():
        for ending, action in ENDINGS.items():
            folder = work / f'path-{shape}-{ending}'
            shutil.rmtree(folder, ignore_errors=True)
            shutil.copytree(tool_path(work), folder, symlinks=True)
            (folder / 'qemu-img').unlink()
            (folder / 'qemu-img').write_text('#!/bin/sh\nfor out; do :; done\n' +
                                             body.format(action=action.format(hang=HANG)))
            (folder / 'qemu-img').chmod(0o755)
            for name in ('sh', 'yes', 'dd', 'sleep'):
                if not (folder / name).exists():
                    (folder / name).symlink_to(shutil.which(name))
            proc, scratch = start(f'session-{shape}-{ending}', check + ['--base', 'debian', str(disks['clean'])],
                                  str(folder))
            code, out, err, left = finish(proc, scratch)
            time.sleep(0.2)
            alive = live(f'{HANG}')
            ok = code == 1 and len(lines_of(out)) == 1 and fixed_forms(out) and out.startswith('brand-check: FAIL (refused: ') \
                and not err and not left and not alive
            say(f'debian-session-{shape}-{ending}', ok, f'exit={code}, {out.strip()[:90]}, {len(alive)} left', out + err)
            for pid in alive:
                os.kill(pid, signal.SIGKILL)
    # Rule C: arguments and disk contents with escape bytes, line ends, a megabyte of text, more
    # findings than are shown: every line printable ASCII and of a fixed form.
    for name, arguments, disk in OUTPUT_CASES:
        proc, scratch = start(name, check + arguments + ([str(disks[disk])] if disk else []), tool_path(work))
        code, out, err, left = finish(proc, scratch, 120)
        count = len(lines_of(out))
        ok = code == 1 and fixed_forms(out) and not err and not left and count <= 5 * 502 + 1 and \
            (name != 'debian-output-hostile-disk' or '  ... and ' in out and max(block_sizes(out)) <= 500 + 1) and \
            (name not in ('debian-output-bad-option', 'debian-output-bad-base', 'debian-output-bad-groups') or
             out == f'brand-check: FAIL (refused: {"bad groups" if "groups" in name else "bad arguments"})\n') and \
            (name != 'debian-output-earlier-base' or out == RETIRED_REFUSAL) and \
            (name != 'debian-output-odd-disk-name' or
             out == 'brand-check: FAIL (refused: the disk cannot be read (FileNotFoundError))\n')
        say(name, ok, f'exit={code}, {count} lines, {len(out)} bytes', out[-600:] + err)
    # Rule D: each kind of verdict x each state of the streams: the right status, the lines on the
    # output or else on the error stream, never a traceback.
    for disk in VERDICT_DISKS:
        status = {'passing': 0, 'failing': 1, 'refused': 1}[disk]
        for streams in STREAMS:
            proc, scratch = start(f'streams-{disk}-{streams}', check + ['--base', 'debian', str(disks[disk])],
                                  tool_path(work), streams=streams)
            code, out, err, left = finish(proc, scratch)
            wanted = 1 if streams == 'both-closed' else status
            shown_on = err if streams in ('output-closed', 'output-full') else out
            last = lines_of(shown_on)[-1:] or ['']
            ok = code == wanted and 'Traceback' not in out + err and not left and \
                (streams == 'both-closed' or last[0].startswith('brand-check: ') and fixed_forms(shown_on))
            say(f'debian-streams-{disk}-{streams}', ok, f'exit={code} (wanted {wanted}), scratch {len(left)} left',
                out + err)
    # Rule D: a clean-up that fails turns a passing verdict into the fixed failure.
    code = ('import importlib.util, sys; spec = importlib.util.spec_from_file_location("bc", sys.argv[1]);'
            'bc = importlib.util.module_from_spec(spec); spec.loader.exec_module(bc);'
            'bc.remove_scratch = lambda state: (_ for _ in ()).throw(OSError("stand-in"));'
            'sys.exit(bc.main(sys.argv[2:]))')
    proc, scratch = start('cleanup-fails', [sys.executable, '-B', '-c', code, str(ROOT / 'image/brand-check.py'),
                                            '--base', 'debian', str(disks['passing'])], tool_path(work))
    code, out, err, _left = finish(proc, scratch)
    say('debian-cleanup-fails', code == 1 and out == 'brand-check: FAIL (refused: the scratch folder could not be '
        'removed)\n' and not err, f'exit={code}', out + err)
    # Rule D: a signal during the clean-up (here sent by a stand-in for it, on a passing disk) is
    # the signal refusal, never the PASS computed before it.
    code = ('import importlib.util, os, signal, sys; spec = importlib.util.spec_from_file_location("bc", sys.argv[1]);'
            'bc = importlib.util.module_from_spec(spec); spec.loader.exec_module(bc); bc.take_signals();'
            'remove = bc.remove_scratch;'
            'bc.remove_scratch = lambda state: (remove(state), os.kill(os.getpid(), signal.SIGTERM));'
            'sys.exit(bc.main(sys.argv[2:]))')
    proc, scratch = start('signal-in-cleanup', [sys.executable, '-B', '-c', code, str(ROOT / 'image/brand-check.py'),
                                                '--base', 'debian', str(disks['passing'])], tool_path(work))
    code, out, err, left = finish(proc, scratch)
    say('debian-signal-in-cleanup', code == 1 and out == 'brand-check: FAIL (refused: interrupted by signal SIGTERM)\n'
        and not err and not left, f'exit={code}, {out.strip()[:80]}', out + err)
    for name in ('endings-clean', 'endings-failing', 'endings-hostile', 'endings-odd-id'):
        shutil.rmtree(work / name, ignore_errors=True)
    return results.count(False), len(results)


if __name__ == '__main__':
    sys.exit(main())
