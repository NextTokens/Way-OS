#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of image/brand-check.py on small stand-in disks. Needs no built image and no guest.

One clean branded disk must pass; one disk per rule, each changing one thing, must fail in that
rule's group (and only be reported, exit 0, when that group is not enforced). Disks are made by
an ordinary user with mke2fs -d, mkfs.vfat/mtools and sgdisk (tests/way-release/fixtures.py).
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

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


def clean_root():
    values = brand.conf()
    files = {path.lstrip('/'): text for path, (_mode, text) in brand.identity(values, BUILD).items()}
    files.update({
        'var/lib/dpkg/status': dpkg_status(['base-files', 'gnome-shell', 'waylinux-brand',
                                            'waylinux-base-files', 'gnome-session']),
        'usr/share/icons/hicolor/scalable/apps/waylinux-logo.svg': brand.source('logo', values),
        'usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override': brand.gschema_override(values),
        'usr/share/applications/org.gnome.Terminal.desktop':
            '[Desktop Entry]\nName=Terminal\nExec=gnome-terminal\n',
        'usr/share/wayland-sessions/gnome.desktop': '[Desktop Entry]\nName=GNOME\nExec=gnome-session\n',
        'etc/hostname': values['DEFAULT_HOSTNAME'] + '\n',
        # A distributor name inside a script's comment and outside the shown fields is allowed.
        'etc/update-motd.d/20-way': '#!/bin/sh\n# derived from a Canonical script\necho hello\n',
        'usr/share/applications/tool.desktop': '[Desktop Entry]\nName=Tool\nExec=/usr/lib/ubuntu-x/tool\n',
        # An archive source shipped disabled, with a factual comment, and a commented one-line entry.
        'etc/apt/sources.list.d/ubuntu.sources': '# The Ubuntu archive, a dated snapshot\nTypes: deb\n'
            'URIs: https://snapshot.ubuntu.com/ubuntu/20261101T000000Z\nSuites: resolute\n'
            'Components: main\nEnabled: no\n',
        'etc/apt/sources.list': '# deb http://archive.ubuntu.com/ubuntu resolute main\n',
    })
    return files


def clean_boot():
    return {'grub/grub.cfg': "menuentry 'WayLinux' --class waylinux {\n  linux /vmlinuz-7.3.4-way+\n}\n",
            'vmlinuz-7.3.4-way+': fixtures.pe_image({'.text': b'stub'})}


def clean_esp():
    osrel = brand.os_release(brand.conf(), BUILD).encode()
    return {'EFI/BOOT/BOOTX64.EFI': fixtures.pe_image({'.text': b'stub'}),
            'EFI/Linux/way.efi': fixtures.pe_image({'.osrel': osrel, '.cmdline': b'quiet'})}


def make_disk(work, name, root, boot, esp, links=()):
    folder = work / name
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    tree = {key: (value.encode() if isinstance(value, str) else value) for key, value in root.items()}
    source = fixtures.tree(folder / 'root', tree, EPOCH)
    for link, target in links:
        (source / link).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, source / link)
    boot_source = fixtures.tree(folder / 'boot', {k: (v.encode() if isinstance(v, str) else v)
                                                  for k, v in boot.items()}, EPOCH)
    parts = [('esp', fixtures.fat_image(folder / 'esp.img', esp, size=40 * MIB)),
             ('boot', fixtures.ext4_image(folder / 'boot.img', boot_source, 16 * MIB, EPOCH)),
             ('root', fixtures.ext4_image(folder / 'root.img', source, 24 * MIB, EPOCH))]
    disk = fixtures.disk(folder / 'disk.qcow2', parts)
    for _kind, path in parts:
        Path(path).unlink()
    return disk


def run_check(disk, *options):
    result = subprocess.run([sys.executable, str(ROOT / 'image/brand-check.py'), *options, str(disk)],
                            capture_output=True, text=True, env={**os.environ})
    return result.returncode, result.stdout + result.stderr


def main():
    work = Path(os.environ['TMPDIR']) / 'brand-check-fixtures'
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    links = [('etc/os-release', '../usr/lib/os-release')]
    cases = []

    def case(name, group, root=None, boot=None, esp=None, drop=(), extra_links=()):
        r, b, e = clean_root(), clean_boot(), clean_esp()
        r.update(root or {})
        b.update(boot or {})
        e.update(esp or {})
        for key in drop:
            r.pop(key)
        cases.append((name, group, r, b, e, links + list(extra_links)))

    case('clean', None)
    case('brand-package', 'brand', root={'var/lib/dpkg/status': dpkg_status(['waylinux-brand', 'ubuntu-wallpapers'])})
    case('brand-logo-file', 'brand', root={'usr/share/pixmaps/ubuntu-logo.png': b'\x89PNG'})
    case('brand-own-logo-missing', 'brand', drop=['usr/share/icons/hicolor/scalable/apps/waylinux-logo.svg'])
    case('dress-package', 'dress', root={'var/lib/dpkg/status': dpkg_status(['waylinux-brand', 'ubuntu-session'])})
    case('dress-session-mode', 'dress', root={'usr/share/gnome-shell/modes/ubuntu.json': '{}'})
    case('dress-yaru', 'dress', root={'var/lib/dpkg/status': dpkg_status(['waylinux-brand', 'yaru-theme-gtk'])})
    case('identity-os-release', 'identity', root={'usr/lib/os-release': 'NAME="Ubuntu"\nID=ubuntu\n'})
    case('identity-os-release-id', 'identity', root={'usr/lib/os-release': 'NAME="Other"\nID=other\n'})
    case('identity-issue', 'identity', root={'etc/issue': 'Ubuntu 26.04.1 LTS \\n \\l\n'})
    # The distributor's script diverted aside is never run by run-parts, so never shown; the
    # same text under a name run-parts runs is a finding (identity-motd).
    case('identity-motd-diverted', None, root={'etc/update-motd.d/10-help-text.distrib':
                                                '#!/bin/sh\nprintf " * Support: https://ubuntu.com/pro\\n"\n'})
    case('identity-motd', 'identity', root={'etc/update-motd.d/10-help-text':
                                             '#!/bin/sh\nprintf " * Support: https://ubuntu.com/pro\\n"\n'})
    case('identity-legal', 'identity', root={'etc/legal': brand.legal(brand.conf()) +
                                              'The programs included with the Ubuntu system are free software;\n'})
    case('identity-grub', 'identity', boot={'grub/grub.cfg': "menuentry 'Ubuntu, with Linux 7.0.0-38-generic' {\n}\n"})
    case('identity-uki-osrel', 'identity', esp={'EFI/Linux/way.efi': fixtures.pe_image(
        {'.osrel': b'NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 26.04.1 LTS"\n'})})
    # The project-signed systemd-boot's own .osrel: its name and package version are factual; a
    # distributor name in any other form there is a finding (identity-uki-elsewhere).
    case('identity-loader-version', None, esp={'EFI/BOOT/BOOTX64.EFI': fixtures.pe_image(
        {'.osrel': b'ID=systemd-boot\nVERSION="259.9-0ubuntu0.1"\nNAME="systemd-boot 259.9-0ubuntu0.1"\n'})})
    case('identity-loader-name', 'identity', esp={'EFI/BOOT/BOOTX64.EFI': fixtures.pe_image(
        {'.osrel': b'NAME="systemd-boot for Ubuntu 259.9-0ubuntu0.1"\n'})})
    case('identity-uki-elsewhere', 'identity', esp={'EFI/BOOT/way2.efi': fixtures.pe_image(
        {'.osrel': b'NAME="Ubuntu"\n'})})
    case('identity-uki-boot-partition', 'identity', boot={'efi/way.efi': fixtures.pe_image(
        {'.osrel': b'PRETTY_NAME="Ubuntu 26.04.1 LTS"\n'})})
    case('identity-desktop-name', 'identity', root={'usr/share/applications/x.desktop':
                                                     '[Desktop Entry]\nName=Ubuntu Software\n'})
    case('identity-override', 'identity', root={'usr/share/glib-2.0/schemas/50_x.gschema.override':
                                                 "[org.gnome.login-screen]\nlogo='/usr/share/pixmaps/ubuntu-logo.svg'\n"})
    case('services-package', 'services', root={'var/lib/dpkg/status': dpkg_status(['waylinux-brand', 'snapd'])})
    case('services-archive-source', 'services', root={'etc/apt/sources.list.d/ubuntu.sources':
        'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: resolute\nComponents: main\n'})
    case('services-archive-line', 'services', root={'etc/apt/sources.list':
        'deb http://archive.ubuntu.com/ubuntu resolute main\n'})
    case('services-motd', 'services', root={'etc/update-motd.d/50-landscape-sysinfo': '#!/bin/sh\necho x\n'})
    case('boot-esp-directory', 'boot', esp={'EFI/ubuntu/grubx64.efi': b'MZ'})
    case('boot-kernel-package', 'boot', root={'var/lib/dpkg/status': dpkg_status(['waylinux-brand', 'linux-image-7.0.0-38-generic'])})
    # An exact exception (KEPT): passes while the kept package that needs it is installed, and is
    # printed as kept; without that dependent it is a finding of its group like any other.
    case('services-kept-with-dependent', None, root={'var/lib/dpkg/status': dpkg_status(
        ['waylinux-brand', 'libsnapd-glib-2-1', 'libpipewire-0.3-modules'])})
    case('services-kept-alone', 'services', root={'var/lib/dpkg/status': dpkg_status(
        ['waylinux-brand', 'libsnapd-glib-2-1'])})

    failures = 0
    for name, group, root, boot, esp, case_links in cases:
        disk = make_disk(work, name, root, boot, esp, case_links)
        strict, out = run_check(disk)
        builder, out_builder = run_check(disk, '--builder')
        if group is None:
            ok = strict == 0 and builder == 0
        else:
            # Every group has landed since the preview stack: --builder enforces all five too.
            landed = group in ('brand', 'dress', 'identity', 'services', 'boot')
            ok = strict == 1 and f'brand-check {group} (enforced): 0' not in out and \
                (builder == 1) == landed and f'brand-check {group} (' in out_builder
            # A finding of one rule lands in its own group, never in another.
            others = [g for g in ('brand', 'dress', 'identity', 'services', 'boot') if g != group]
            ok = ok and all(f'brand-check {g} (enforced): 0 finding' in out for g in others)
        if name == 'services-kept-with-dependent':
            ok = ok and 'kept libsnapd-glib-2-1 (libsnapd-glib*): needed by libpipewire-0.3-modules' in out
        # A folder of the EFI partition is never read as a file (mtype would type its files again).
        ok = ok and not any(f'shown-name esp:/EFI/{folder}:' in out for folder in ('BOOT', 'Linux', 'ubuntu'))
        print(f'brand-check case {name}: {"PASS" if ok else "FAIL"} (strict={strict}, builder={builder})')
        if not ok:
            failures += 1
            print(out + out_builder)
        shutil.rmtree(work / name)
    print(f'brand-check fixtures: {len(cases) - failures}/{len(cases)} PASS')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
