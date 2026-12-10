#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host self-test of the preview root's package rules (image/packages).

Builds small GPT disks with ext4 file systems from fixture trees (unprivileged:
sfdisk and mkfs.ext4 on files, qemu-img), and requires that image/packages/check.py
passes the good one and fails each broken one for its own reason; that
image/reproducible.py names the partitions in both GPT copies, deterministically;
that tests/way-reprobuild/packages.py tells two package lists apart; and that the
lists themselves and every guest script that installs packages keep the rules.
"""
import contextlib
import copy
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from unittest import mock
import uuid
import zlib
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('TMPDIR', ROOT / 'local/tmp/way-packages')).resolve()
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / 'image'), str(ROOT / 'image/packages')]
import check as image_check  # noqa: E402  pylint: disable=wrong-import-position
import guest as image_guest  # noqa: E402  pylint: disable=wrong-import-position
import reproducible  # noqa: E402  pylint: disable=wrong-import-position
import importlib.util  # noqa: E402  pylint: disable=wrong-import-position,wrong-import-order

_SPEC = importlib.util.spec_from_file_location('brand_check', ROOT / 'image/brand-check.py')
brand_check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(brand_check)

RELEASE = '7.9.9-way+'
# ai's route (rule R1, image/packages/action_route.py): the wrappers root.sh writes, byte for byte.
ROUTE = image_check.action_route
QUESTION_AI = ROUTE.QUESTION_WRAPPER
OLD_AI = QUESTION_AI.replace(b'exec ', b'export WAY_ACTION_CLIENT=/usr/lib/way-image/way-action\nexec ')
# The route's files are mode 0755 and root's (0:0) on an image (root.sh, the agentic installer,
# run as root); a fixture's are too (ext4_image), unless given as ('owner', uid, gid, mode, data).
# So are the folders on their way (ROUTE.FOLDERS, the root among them): 0755 and root's, unless
# given as ('folder', uid, gid, mode).
ROUTE_EXECUTABLES = frozenset({ROUTE.AI_WRAPPER, ROUTE.ASK_WRAPPER, ROUTE.BASE_ACTION, ROUTE.AGENTIC_ACTION})
FAILED = []


def result(name, good, detail=''):
    print(f"way-packages selftest: {'ok' if good else 'FAIL'} {name}{': ' + detail if detail and not good else ''}")
    if not good:
        FAILED.append(name)


def elf(needed=(), interpreter=b'/lib64/ld-linux-x86-64.so.2', salt=b''):
    """A small 64-bit ELF executable with an interpreter and DT_NEEDED entries."""
    base = 0x400000
    strtab = b'\0' + b''.join(name.encode() + b'\0' for name in needed) + salt + b'\0'
    header_size, ph_size = 64, 56
    phnum = 3 if interpreter else 2
    interp_at = header_size + phnum * ph_size
    interp = (interpreter + b'\0') if interpreter else b''
    strtab_at = interp_at + len(interp)
    dynamic_at = (strtab_at + len(strtab) + 7) & ~7
    offsets, cursor = [], 1
    for name in needed:
        offsets.append(cursor)
        cursor += len(name) + 1
    dynamic = b''.join(struct.pack('<qQ', 1, at) for at in offsets)
    dynamic += struct.pack('<qQ', 5, base + strtab_at) + struct.pack('<qQ', 10, len(strtab))
    dynamic += struct.pack('<qQ', 0, 0)
    size = dynamic_at + len(dynamic)
    ident = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    data = bytearray(ident + struct.pack('<HHIQQQIHHHHHH', 2, 62, 1, base, header_size, 0, 0,
                                         header_size, ph_size, phnum, 64, 0, 0))
    data += struct.pack('<IIQQQQQQ', 1, 5, 0, base, base, size, size, 0x1000)
    if interpreter:
        data += struct.pack('<IIQQQQQQ', 3, 4, interp_at, base + interp_at, base + interp_at,
                            len(interp), len(interp), 1)
    data += struct.pack('<IIQQQQQQ', 2, 6, dynamic_at, base + dynamic_at, base + dynamic_at,
                        len(dynamic), len(dynamic), 8)
    data += interp + strtab
    data += b'\0' * (dynamic_at - len(data)) + dynamic
    return bytes(data)


def kind_names(kind):
    return sorted(image_check.listed(kind) | image_check.own())


def snapshot():
    return image_check.archive()


def old_image_tree(kind='standard'):
    """The four-partition fixture's package tree (Debian's lists and pin)."""
    values = snapshot()
    url = values['WL_ARCHIVE_URL'].rstrip('/') + '/' + values['WL_ARCHIVE_SNAPSHOT'] + '/'
    names = kind_names(kind)
    libc = elf(salt=b'libc')
    loader = elf(interpreter=None, salt=b'loader')
    curl = elf(('libc.so.6',), salt=b'curl')
    grub = elf(interpreter=None, salt=b'grub-module')
    ours = elf(('libc.so.6',), salt=b'ours')
    ai = elf(('libcurl.so.4', 'libc.so.6'))
    files = {
        'usr/lib/x86_64-linux-gnu/libc.so.6': libc,
        'usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2': loader,
        'usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0': curl,
        'usr/lib/grub/i386-pc/normal.mod': grub,
        'usr/lib/way-w1/agentd': ours,
        f'usr/lib/modules/{RELEASE}/kernel/way.ko': elf(interpreter=None, salt=b'module'),
        'opt/way-ask/bin/ai': ai,
        # ai's wrapper on an image other than the agentic one, naming the base action client (rule R1).
        image_check.AI_WRAPPER: QUESTION_AI,
        image_check.BASE_ACTION: (ROOT / 'image/guest/way-action').read_bytes(),
        ROUTE.ASK_WRAPPER: ROUTE.ASK,
        'usr/lib/way-prompt/card.js': b'// trusted screen consent card\n',
        'usr/lib/systemd/system/way-prompt.service': b'[Service]\nExecStart=/usr/lib/way-prompt/way-prompt\n',
        'usr/lib/systemd/system/way-ask.service': b'[Service]\nRuntimeDirectory=way-ask way-desktop-ask\n',
        'etc/tmpfiles.d/way-desktop-ask.conf': b'd /run/way-desktop-ask 0755 root root -\n',
    }
    # Our extension as the image installs it: its tracked files and the schema compiled from them.
    for name, data in image_check.shipguard._extension_files().items():
        files[f'usr/share/gnome-shell/extensions/way-desktop@waylinux/{name}'] = data
    files['usr/share/gnome-shell/extensions/way-desktop@waylinux/schemas/gschemas.compiled'] = b'GVariant'
    lists = {
        'libc6': ['/usr/lib/x86_64-linux-gnu/libc.so.6', '/lib64/ld-linux-x86-64.so.2',
                  '/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'],
        'libcurl4t64': ['/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0',
                        '/usr/lib/x86_64-linux-gnu/libcurl.so.4'],
        'grub-pc-bin': ['/usr/lib/grub/i386-pc/normal.mod'],
    }
    for package, paths in lists.items():
        assert package in names, package
        files[f'var/lib/dpkg/info/{package}.list'] = ('/.\n' + '\n'.join(paths) + '\n').encode()
        files[f'var/lib/dpkg/info/{package}.md5sums'] = ''.join(
            f'{hashlib.md5(files[path.lstrip("/")]).hexdigest()}  {path.lstrip("/")}\n'
            for path in paths if path.lstrip('/') in files).encode()
    files['var/lib/dpkg/status'] = ''.join(
        f'Package: {name}\nStatus: install ok installed\nVersion: 1.0-{index}\n'
        f'Description: fixture\n line\n\n' for index, name in enumerate(names)).encode()
    files['etc/way/distribution-packages'] = ''.join(
        f'{name}\t1.0-{index}\n' for index, name in enumerate(names)).encode()
    files['etc/way/guest-built'] = (
        '# fixture\n# tool gcc 1\n'
        f'{hashlib.sha256(ai).hexdigest()}  /opt/way-ask/bin/ai\n').encode()
    files['etc/way/image-manifest'] = (
        f'format=1\nkernel_release={RELEASE}\narchive_snapshot={values["WL_ARCHIVE_SNAPSHOT"]}\n').encode()
    files['etc/way/archive-snapshot'] = (
        f'snapshot={values["WL_ARCHIVE_SNAPSHOT"]}\nurl={url}\nkind={kind}\n').encode()
    files['etc/apt/sources.list'] = b'# elsewhere\n'
    # The entry the seal writes, as it writes it.
    files[image_check.SOURCES] = debian_packages().sources_text(values).encode()
    files[image_check.PREFERENCES] = (
        f'Package: {" ".join(image_check.refused("refused"))}\nPin: version *\n'
        'Pin-Priority: -1\n').encode()
    files['var/lib/apt/lists/lock'] = b''
    files[image_check.BOOT_PIN] = (ROOT / 'image/debian/way-boot.pref').read_bytes()
    files[image_check.EXPOSURE] = (ROOT / 'image/guest/99-way-kernel-exposure.conf').read_bytes()
    files['usr/lib/sysctl.d/55-kernel-hardening.conf'] = b'kernel.kptr_restrict = 1\n'
    boot = {'grub/i386-pc/normal.mod': grub, 'grub/grub.cfg': b'# fixture\n'}
    manifest = (f'format=1\nkernel_release={RELEASE}\n'
                f'{hashlib.sha256(ours).hexdigest()}  bin/agentd\n')
    return files, boot, manifest


def good_tree(kind='standard'):
    """A four-partition image fixture (the earlier layout, a boot partition beside the ESP and
    BIOS ones) with Debian's lists and pin: for the naming case and the Debian layout's rejection."""
    return old_image_tree(kind)


def write_tree(files, folder):
    for path, data in files.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, tuple) and data[0] == 'symlink':
            target.symlink_to(data[1])
        elif isinstance(data, tuple) and data[0] == 'folder':
            target.mkdir(parents=True, exist_ok=True)
        elif isinstance(data, tuple) and data[0] in ('mode', 'owner'):
            target.write_bytes(data[-1])
            target.chmod(data[-2])
        else:
            target.write_bytes(data)
            if path in ROUTE_EXECUTABLES:
                target.chmod(0o755)
    # root.sh makes the Ask Bar readable by the desktop account after copying it.
    # Give the synthetic root the same modes, including when the host umask is 0077.
    extension = folder / 'usr/share/gnome-shell/extensions/way-desktop@waylinux'
    if extension.is_dir():
        for member in (extension, *extension.rglob('*')):
            if not isinstance(files.get(member.relative_to(folder).as_posix()), tuple):
                member.chmod(0o755 if member.is_dir() else 0o644)


def ext4_image(files, folder, label, path, megabytes):
    write_tree(files, folder)
    with path.open('wb') as stream:
        stream.truncate(megabytes * 1024 * 1024)
    # The selected tool root's mkfs.ext4, in the environment env.sh gives (tools/toolroot-bin first
    # in PATH, whose mkfs.ext4 pins the tree's image/mke2fs.conf): on Debian mkfs.ext4 is in
    # /usr/sbin, which an ordinary user's PATH does not hold.
    tool = ['sh', '-c', 'WL=$1; shift; . "$WL/env.sh"; exec "$@"', 'env.sh', str(ROOT)]
    subprocess.run(tool + ['mkfs.ext4', '-q', '-F', '-b', '4096', '-L', label, '-d', str(folder), str(path)],
                   check=True)
    # mkfs.ext4 -d gives each file its source's owner (this test's account). The route's files
    # are root's on an image (rule R1), so a fixture's are set to 0:0 with the tool root's
    # debugfs; an ('owner', uid, gid, mode, data) file is set to its own owner.
    owners = {name: data[1:3] for name, data in files.items() if isinstance(data, tuple) and data[0] == 'owner'}
    owners.update({name: (0, 0) for name, data in files.items()
                   if name in ROUTE_EXECUTABLES and name not in owners
                   and (not isinstance(data, tuple) or data[0] == 'mode')})
    commands = [f'sif /{name} uid {uid}\nsif /{name} gid {gid}\n' for name, (uid, gid) in sorted(owners.items())]
    if (folder / 'usr').is_dir():
        for place in ROUTE.FOLDERS:
            planted = files.get(place)
            if isinstance(planted, tuple) and planted[0] == 'folder':
                uid, gid, mode = planted[1:]
            elif (folder / place).is_dir() and (folder / place).resolve() == folder.resolve() / place:
                uid, gid, mode = 0, 0, 0o755  # a real folder, no link on its way
            else:
                continue
            commands.append(f'sif /{place} uid {uid}\nsif /{place} gid {gid}\nsif /{place} mode 0{0o40000 | mode:o}\n')
    if commands:
        script = path.with_name(path.name + '.owners')
        script.write_text(''.join(commands))
        done = subprocess.run(tool + ['debugfs', '-w', '-f', str(script), str(path)],
                              capture_output=True, text=True, check=False)
        script.unlink()
        if done.returncode != 0 or 'sif:' in done.stderr or 'not found' in done.stderr:
            raise SystemExit(f'selftest: setting the route\'s owners and folder modes failed: {done.stderr}')


SFDISK_TYPES = {'root': reproducible.ROOT_TYPE, 'boot': reproducible.BOOT_TYPE,
                'bios': reproducible.BIOS_TYPE, 'esp': reproducible.ESP_TYPE}


# The root partition for a tree with the standard image's programs built through their recipes
# (debian_guest_tree): 41.8 MB of files with the common C flags' -g3 (the macro table the
# fortify rule reads) need a 52 MB ext4 root (journal and metadata included); 96 MB leaves room
# for the programs to grow. The small fixture trees (good_tree, debian_tree: well under 1 MB) keep
# the default of 48.
GUEST_TREE_ROOT_MEGABYTES = 96


def disk(work, name, root_files, boot_files, names=None, root_label='waylinux-root', root_megabytes=48):
    """A raw GPT disk laid out like the image (root 1, boot 13, BIOS 14, ESP 15) as qcow2; with
    boot_files None, like the Debian image (root 1, BIOS 14, ESP 15, no boot partition)."""
    names = names or {kind: reproducible.PARTITION_NAMES[guid] for kind, guid in SFDISK_TYPES.items()}
    folder = work / f'{name}-tree'
    shutil.rmtree(folder, ignore_errors=True)
    root = work / f'{name}.root'
    boot = work / f'{name}.boot'
    ext4_image(root_files, folder / 'root', root_label, root, root_megabytes)
    if boot_files is not None:
        ext4_image(boot_files, folder / 'boot', 'BOOT', boot, 16)
    raw = work / f'{name}.raw'
    raw.unlink(missing_ok=True)
    with raw.open('wb') as stream:
        stream.truncate((48 + root_megabytes) * 1024 * 1024)
    layout = [
        ('1', 2048 + 32768 + 2048 + 16384, root_megabytes * 2048, 'root'),
        ('13', 2048, 32768, 'boot'),
        ('14', 2048 + 32768, 2048, 'bios'),
        ('15', 2048 + 32768 + 2048, 16384, 'esp'),
    ]
    if boot_files is None:
        layout = [row for row in layout if row[3] != 'boot']
    script = 'label: gpt\n' + ''.join(
        f'{raw}{number} : start={start}, size={size}, type={SFDISK_TYPES[kind]}, name="{names[kind]}"\n'
        for number, start, size, kind in layout)
    subprocess.run(['sfdisk', '-q', str(raw)], input=script.encode(), check=True,
                   stdout=subprocess.DEVNULL)
    with raw.open('r+b') as target:
        for path, start in ((root, layout[0][1]), (boot, layout[1][1]))[:2 if boot_files is not None else 1]:
            target.seek(start * 512)
            with path.open('rb') as source:
                shutil.copyfileobj(source, target)
    image = work / f'{name}.qcow2'
    image.unlink(missing_ok=True)
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(raw), str(image)], check=True)
    for path in (root, boot, raw):
        path.unlink(missing_ok=True)
    shutil.rmtree(folder)
    return image


def run_check(image, kind, manifest_path, base=None, agentic=None):
    """check.py on the image; agentic: the agentic manifest, given with --agentic."""
    options = ['--base', base] if base else []
    if base in (None, 'debian'):
        # The Debian base (the default): its table is judged against the self-test's small layout.
        options += ['--layout', str(DEBIAN_LAYOUT)]
    manifests = [str(manifest_path)]
    if agentic is not None:
        options.append('--agentic')
        manifests.append(str(agentic))
    done = subprocess.run([sys.executable, '-B', str(ROOT / 'image/packages/check.py'),
                           *options, str(image), kind, *manifests], capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def sealed_pins(values):
    """(APT's file name, pinned SHA-256) of each pinned signed index, as packages/guest.py's seal
    records them: the file name as tools/instance/debian/apt-snapshot.sh makes it."""
    url = {'debian': values['WL_ARCHIVE_URL'], 'debian-security': values['WL_ARCHIVE_SECURITY_URL']}
    rows = []
    for line in (ROOT / 'tools/instance/debian/archive-pins').read_text().splitlines():
        if line.startswith('index '):
            _, index, _, digest = line.split()
            archive_name, suite = index.split('/')
            path = url[archive_name].removeprefix('https://') + f'/{values["WL_ARCHIVE_SNAPSHOT"]}/dists/{suite}/InRelease'
            rows.append((path.replace('/', '_'), digest))
    return rows
# The Debian fixtures' disk: image/debian/layout's form, small; its table written by the project's
# own writer from the commits the fixture manifest names (check.py --base debian, rule N4).
DEBIAN_LAYOUT_TEXT = '''layout version=1 disk=192MiB align=1MiB guid=disk-guid
partition entry=3 type=bios start=1MiB size=1MiB fs=none name=waylinux-bios label=none uuid=none seed=none
partition entry=4 type=esp start=2MiB size=40MiB fs=fat32 name=waylinux-efi label=WAYLINUXEFI uuid=efi-volume seed=none
partition entry=2 type=boot start=42MiB size=16MiB fs=ext4 name=waylinux-boot label=waylinux-boot uuid=boot-uuid seed=boot-hash
partition entry=1 type=root start=58MiB size=rest fs=ext4 name=waylinux-root label=waylinux-root uuid=root-uuid seed=root-hash
'''
DEBIAN_LAYOUT = Path(tempfile.gettempdir()) / 'way-packages-debian-layout'
COMMITS = ('a' * 40, 'b' * 40)


def layout_disk(work, name, root_files, boot_files, gap=None):
    """A Debian fresh-root disk as qcow2: the writer's table from DEBIAN_LAYOUT and COMMITS, the
    root and boot file systems at their partitions; gap: bytes written between the table and the
    first partition."""
    import disklayout  # pylint: disable=import-outside-toplevel
    layout = disklayout.load(DEBIAN_LAYOUT)
    places = disklayout.extents(layout)
    folder = work / f'{name}-tree'
    shutil.rmtree(folder, ignore_errors=True)
    raw = work / f'{name}.raw'
    raw.unlink(missing_ok=True)
    with raw.open('wb') as stream:
        stream.truncate(layout['disk'])
    disklayout.write(raw, layout, *COMMITS)
    for kind, files, label in (('root', root_files, 'waylinux-root'), ('boot', boot_files, 'waylinux-boot')):
        part = work / f'{name}.{kind}'
        ext4_image(files, folder / kind, label, part, places[kind][1] // (1024 * 1024))
        with raw.open('r+b') as target, part.open('rb') as source:
            target.seek(places[kind][0])
            shutil.copyfileobj(source, target)
        part.unlink()
    if gap:
        with raw.open('r+b') as target:
            target.seek(places['bios'][0] - 4096)
            target.write(gap)
    image = work / f'{name}.qcow2'
    image.unlink(missing_ok=True)
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(raw), str(image)], check=True)
    raw.unlink()
    shutil.rmtree(folder)
    return image


def debian_packages():
    """image/packages/debian/debian.py as a module, its keyring the archive's usual path."""
    spec = importlib.util.spec_from_file_location('debian_packages', ROOT / 'image/packages/debian/debian.py')
    debian = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(debian)
    debian.keyring = lambda: Path('/usr/share/keyrings/debian-archive-keyring.pgp')
    return debian


def debian_tree(kind='standard'):
    """The good tree of a Debian image (image/packages/check.py --base debian): its lists, its
    two archives' entry as packages/debian.py seals it, its pin."""
    files, _, manifest = good_tree(kind)
    debian = debian_packages()
    saved = image_check.PACKAGES
    image_check.PACKAGES = ROOT / 'image/packages/debian'
    try:
        values = image_check.archive()
        names = sorted(image_check.listed(kind) | image_check.own())
        refused_names = image_check.refused('refused')
    finally:
        image_check.PACKAGES = saved
    url = values['WL_ARCHIVE_URL'].rstrip('/') + '/' + values['WL_ARCHIVE_SNAPSHOT'] + '/'
    # Rule N2: a package's plain file with its sum, a configuration file as dpkg recorded it, and
    # one this project edits on purpose (image/debian/conffile-edits).
    files['usr/share/doc/libc6/copyright'] = b'fixture copyright\n'
    files['var/lib/dpkg/info/libc6.md5sums'] += (
        f'{hashlib.md5(files["usr/share/doc/libc6/copyright"]).hexdigest()}  usr/share/doc/libc6/copyright\n').encode()
    # Two diversions as the image has them: one of a /lib path (usr-is-merged's), which is not one
    # of the /usr path a package lists; one held by the package whose file it is (vim-tiny's), whose
    # file stays at its path; the diverted place holds another file.
    files['usr/lib/x86_64-linux-gnu/libfixture.so.1'] = b'fixture library\n'
    files['usr/share/doc/libc6/help.txt'] = b'fixture help\n'
    files['usr/share/doc/libc6/help.txt.libc6-tiny'] = b'the other help\n'
    files['var/lib/dpkg/info/libc6.md5sums'] += ''.join(
        f'{hashlib.md5(files[name]).hexdigest()}  {name}\n'
        for name in ('usr/lib/x86_64-linux-gnu/libfixture.so.1', 'usr/share/doc/libc6/help.txt')).encode()
    files['var/lib/dpkg/diversions'] = DIVERSIONS.encode()
    # A configuration file of base-files that waylinux-base-files diverts (the brand's /etc/issue):
    # base-files' own at the diverted place, unchanged; the brand's at the path.
    files['etc/issue'] = b'WayLinux \\n \\l\n'
    files['etc/issue.distrib'] = b'Debian GNU/Linux 13 \\n \\l\n'
    files['etc/ld.so.conf.d/x86_64-linux-gnu.conf'] = b'/usr/lib/x86_64-linux-gnu\n'
    files['etc/gdm3/daemon.conf'] = (b'[daemon]\nAutomaticLoginEnable=false\n'
                                    b'DefaultSession=gnome.desktop\nWaylandEnable=true\nXorgEnable=false\n')
    # And the three dpkg records as remove-on-upgrade on Debian 13, as image/debian/conffile-removals
    # names them with their packages: never installed, absent from a fresh root.
    conffiles = {'libc6': f' /etc/ld.so.conf.d/x86_64-linux-gnu.conf '
                          f'{hashlib.md5(files["etc/ld.so.conf.d/x86_64-linux-gnu.conf"]).hexdigest()}\n',
                 'procps': ' /etc/sysctl.conf newconffile remove-on-upgrade\n',
                 'packagekit': ' /etc/dbus-1/system.d/org.freedesktop.PackageKit.conf newconffile remove-on-upgrade\n',
                 'desktop-file-utils': ' /etc/gnome/defaults.list newconffile remove-on-upgrade\n',
                 'gdm3': f' /etc/gdm3/daemon.conf {"0" * 32}\n',
                 'base-files': f' /etc/issue {hashlib.md5(files["etc/issue.distrib"]).hexdigest()}\n'}
    files['var/lib/dpkg/status'] = ''.join(
        f'Package: {name}\nStatus: install ok installed\nVersion: 1.0-{index}\n'
        + (f'Conffiles:\n{conffiles[name]}' if name in conffiles else '')
        + 'Description: fixture\n line\n\n' for index, name in enumerate(names)).encode()
    files['etc/way/distribution-packages'] = ''.join(
        f'{name}\t1.0-{index}\n' for index, name in enumerate(names)).encode()
    files['etc/way/image-manifest'] = (
        f'format=1\nkernel_release={RELEASE}\narchive_snapshot={values["WL_ARCHIVE_SNAPSHOT"]}\n').encode()
    files['etc/way/archive-snapshot'] = (
        f'snapshot={values["WL_ARCHIVE_SNAPSHOT"]}\nurl={url}\n'
        f'suites={values["WL_ARCHIVE_SUITES"]}\ncomponents={values["WL_ARCHIVE_COMPONENTS"]}\nkind={kind}\n'
        + ''.join(f'{digest}  {name}\n' for name, digest in sealed_pins(values))
        + f'security_url={values["WL_ARCHIVE_SECURITY_URL"]}/{values["WL_ARCHIVE_SNAPSHOT"]}/\n').encode()
    del files[image_check.SOURCES]
    files['etc/apt/sources.list.d/debian.sources'] = debian.sources_text(values).encode()
    files[image_check.PREFERENCES] = (
        f'Package: {" ".join(refused_names)}\nPin: version *\nPin-Priority: -1\n').encode()
    files[image_check.BOOT_PIN] = (ROOT / 'image/debian/way-boot.pref').read_bytes()
    # A compiled Python file with its source beside it, as Debian's packages leave them.
    files['usr/lib/python3/dist-packages/way_fixture/__pycache__/m.cpython-313.pyc'] = b'compiled'
    files['usr/lib/python3/dist-packages/way_fixture/m.py'] = b'# source\n'
    # And one whose source is a link, as python3.13's sitecustomize.py is on Debian.
    files['usr/lib/python3.13/__pycache__/sitecustomize.cpython-313.pyc'] = b'compiled'
    files['usr/lib/python3.13/sitecustomize.py'] = ('symlink', '/etc/python3.13/sitecustomize.py')
    files['etc/python3.13/sitecustomize.py'] = b'# site\n'
    # And one through a relative link that passes a linked folder.
    files['usr/lib/python3/dist-packages/way_fixture/__pycache__/r.cpython-313.pyc'] = b'compiled'
    files['usr/lib/python3/dist-packages/way_fixture/r.py'] = ('symlink', '../../../../../etc/python3/link/r.py')
    files['etc/python3/link'] = ('symlink', 'real')
    files['etc/python3/real/r.py'] = b'# source\n'
    # What a fresh root holds of its own (rule N5): the brand's host name, the resolver link, an
    # empty machine-id; and a file list for every package (rule N6).
    files['etc/hostname'] = b'waylinux\n'
    files['etc/hosts'] = b'127.0.0.1\tlocalhost\n127.0.1.1\twaylinux\n'
    files['etc/resolv.conf'] = ('symlink', '../run/systemd/resolve/stub-resolv.conf')
    files['etc/machine-id'] = b''
    for name in names:
        files.setdefault(f'var/lib/dpkg/info/{name}.list', b'/.\n')
    manifest += f'outer_commit={COMMITS[0]}\nkernel_commit={COMMITS[1]}\n'
    return files, manifest


KERNEL_SRC = Path(os.environ.get('WL_KERNEL_SRC', ROOT / 'linux'))


def build_env():
    """The one compiler every fixture program is built with: the selected tool root's (WL_TOOLROOT,
    or local/toolroot-debian when unset), its wrappers (tools/toolroot-bin) first on PATH, as
    env.sh puts them; never the build machine's own compiler."""
    return dict(os.environ, TMPDIR=str(SCRATCH),
                PATH=os.pathsep.join([str(ROOT / 'tools/toolroot-bin'), os.environ.get('PATH', '')]))


def build_rows(out, link='dynamic'):
    """Every program row of the standard image built through its recipe into out, linked as
    image/guest-build.sh links them (LINK=dynamic) or as a test build (LINK=static), each with
    the selected tool root's compiler (build_env)."""
    env = build_env()
    commands = [
        ['make', '-s', '-C', 'services', 'BACKEND=kernel', f'OUT={out}/w1', f'KERNEL_SRC={KERNEL_SRC}'],
        ['make', '-s', '-C', 'services/auditlog', f'OUT={out}/auditlog', f'KERNEL_SRC={KERNEL_SRC}', f'LINK={link}'],
        ['make', '-s', '-C', 'services', '-f', 'broker/Makefile', 'way-ask', f'OUT_ROOT={out}/ask',
         'TEST_MOCK=0', 'SAN=0', 'EXTRA_CFLAGS=-Werror'],
        ['sh', 'desktop/prompt/build.sh', f'OUT={out}/prompt', f'KERNEL_SRC={KERNEL_SRC}', f'LINK={link}'],
        ['sh', 'image/programs.sh', f'OUT={out}/image', f'KERNEL_SRC={KERNEL_SRC}', f'LINK={link}'],
        ['env', f'WL_AGENTIC_OUT={out}/agentic', f'WL_AGENTIC_SCRATCH={SCRATCH}/agentic-scratch',
         f'WL_KERNEL_SRC={KERNEL_SRC}', 'sh', 'services/agentic/build.sh', 'kernel', f'LINK={link}'],
    ]
    for command in commands:
        subprocess.run(['prlimit', '--core=1:1', '--', *command], cwd=ROOT, env=env, check=True,
                       stdout=subprocess.DEVNULL)


def as_debian(data):
    """A file built here with the selected tool root's compilers (build_env), unchanged: the
    stand-in for a file built in the Debian builder guest. Every compiler record in it must be
    Debian's; a fixture built with any other compiler stops the self-test."""
    foreign = sorted({m.decode(errors='replace') for m in re.findall(rb'GCC: \(([^)\0]*)\)', data)
                      if not m.startswith(b'Debian ')})
    if foreign:
        raise SystemExit(f'way-packages selftest: a fixture program holds another compiler\'s record: {foreign}')
    return data


def comment_of(data, start):
    at = data.index(start)
    return data[at:data.index(b'\0', at)].decode()


def guest_programs(work):
    """{installed path: bytes} for the standard image's rows as the Debian builder guest would
    install them, and the record lines that name their compilers."""
    out = work / 'rows'
    if not (out / 'agentic/bin/console-drain').is_file():
        build_rows(out)
    rows = image_check.load_policy()
    programs = {path: as_debian((out / row['recipe'] / row['built']).read_bytes())
                for path, row in rows.items() if row['recipe'] != image_check.AGENTIC}
    sample = programs['usr/lib/way-prompt/way-prompt']
    gcc = comment_of(sample, b'GCC: (Debian ')
    rustc = comment_of(sample, b'rustc version ')
    return programs, out, 'gcc ' + gcc[len('GCC: '):], 'rustc ' + rustc[len('rustc version '):]


def guest_record(programs, gcc, rustc):
    rust_version = re.match(r'rustc (\S+) ', rustc)[1]
    return ('# fixture\n# tool gcc 1\n'
            f'# tool rustc {rust_version}+fixture\n# compiler gcc {gcc}\n# compiler rustc {rustc}\n' +
            ''.join(f'{hashlib.sha256(data).hexdigest()}  /{path}\n'
                    for path, data in sorted(programs.items()))).encode()


def debian_guest_tree(work, kind='standard'):
    """The good Debian tree with every program of ours built in the guest: no staged program,
    each row's file at its path and in /etc/way/guest-built, the libraries they need owned by
    the image's packages, libgcc-s1 at the version of the recorded C compiler."""
    files, manifest = debian_tree(kind)
    programs, out, gcc, rustc = guest_programs(work)
    del files['usr/lib/way-w1/agentd'], files['opt/way-ask/bin/ai']
    manifest = ''.join(line + '\n' for line in manifest.splitlines() if not re.match(r'[0-9a-f]{64} ', line))
    files.update(programs)
    files['etc/way/guest-built'] = guest_record(programs, gcc, rustc)
    for package, path in (('libgcc-s1', 'usr/lib/x86_64-linux-gnu/libgcc_s.so.1'),
                          ('libssl3t64', 'usr/lib/x86_64-linux-gnu/libcrypto.so.3'),
                          ('libpam0g', 'usr/lib/x86_64-linux-gnu/libpam.so.0')):
        files[path] = elf(salt=package.encode())
        files[f'var/lib/dpkg/info/{package}.list'] = f'/.\n/{path}\n'.encode()
        files[f'var/lib/dpkg/info/{package}.md5sums'] = f'{hashlib.md5(files[path]).hexdigest()}  {path}\n'.encode()
    version = re.match(r'gcc \(Debian (\S+)\) ', gcc)[1]
    for name in ('var/lib/dpkg/status', 'etc/way/distribution-packages'):
        text = files[name].decode()
        if name.endswith('status'):
            text = re.sub(r'(Package: libgcc-s1\nStatus: install ok installed\nVersion: )\S+', r'\g<1>' + version, text)
        else:
            text = re.sub(r'^libgcc-s1\t\S+$', 'libgcc-s1\t' + version, text, flags=re.M)
        files[name] = text.encode()
    return files, manifest, programs, out, gcc, rustc


def guest_build_cases(work):
    """The Debian base's rule on programs of ours (check.py --base debian, docs/interfaces/
    way-linkpolicy.md): each is admitted only as built in the guest and holding its policy row."""
    DEBIAN_LAYOUT.write_text(DEBIAN_LAYOUT_TEXT)
    files, manifest, programs, out, gcc, rustc = debian_guest_tree(work)
    manifest_path = work / 'manifest-guest'
    manifest_path.write_text(manifest)

    def judged(root, name, manifest_text=None):
        path = manifest_path
        if manifest_text is not None:
            path = work / 'manifest-guest-case'
            path.write_text(manifest_text)
        image = layout_disk(work, name, root, debian_boot(root))
        code, text = run_check(image, 'standard', path, 'debian')
        image.unlink()
        return code, text

    rows = len(programs)
    code, text = judged(files, 'guest-good')
    result('Debian: every program built in the guest holds its row: the image passes',
           code == 0 and f'built={rows}' in text and f'policy: {rows} held' in text, text[-600:])

    def recorded(root, path, data):
        """root with the file at path replaced by data, and the record saying so."""
        root = dict(root)
        root[path] = data
        root['etc/way/guest-built'] = guest_record(
            {p: root[p] for p in programs if p in root} | ({path: data} if path not in programs else {}), gcc, rustc)
        return root

    host_agentd = (out / 'w1/bin/agentd').read_bytes()
    root = dict(files)
    root['usr/lib/way-w1/agentd'] = host_agentd
    code, text = judged(root, 'guest-staged', manifest + f'{hashlib.sha256(host_agentd).hexdigest()}  bin/agentd\n')
    result('Debian: a program staged from the build machine (its hash in the manifest) is refused',
           code == 1 and 'usr/lib/way-w1/agentd: a program staged from the build machine' in text, text[-600:])
    root = dict(files)
    root['etc/way/guest-built'] = b''.join(line for line in files['etc/way/guest-built'].splitlines(True)
                                           if not line.endswith(b' /usr/lib/way-w1/agentd\n'))
    code, text = judged(root, 'guest-unrecorded')
    result('Debian: a program of ours not in the guest record is refused',
           code == 1 and "usr/lib/way-w1/agentd: a program file of no package and not this project's" in text
           and 'agentd (/usr/lib/way-w1/agentd): a program of the policy not recorded' in text, text[-600:])
    # The build machine's compiler is never run here: the stand-in for a program it compiled is
    # the program built with the selected root's compiler, its compiler record rewritten in
    # place (same length) to name another vendor's build of the same version.
    built_ai = (out / 'ask/product/bin/ai').read_bytes()
    assert b'GCC: (Debian ' in built_ai, 'the fixture program carries no record of the Debian compiler'
    machine_ai = built_ai.replace(b'GCC: (Debian ', b'GCC: (Native ')
    code, text = judged(recorded(files, 'opt/way-ask/bin/ai', machine_ai), 'guest-machine-compiler')
    result('Debian: a recorded program compiled by the build machine\'s compiler is refused',
           code == 1 and 'opt/way-ask/bin/ai: compiled by another compiler than the one recorded' in text, text[-600:])
    flags = ROOT / 'services/compat/buildflags.sh'
    cflags = subprocess.run(['sh', str(flags), 'c-exe', str(ROOT), str(work), '/build/case'],
                            capture_output=True, text=True, check=True).stdout.split()
    lazy = work / 'way-prompt-failure-lazy'
    include = out / 'prompt/include'
    subprocess.run(['prlimit', '--core=1:1', '--', 'cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', *cflags,
                    '-pie', '-Wl,-z,relro', '-Wl,-z,lazy', '-Wl,-z,noexecstack', '-Wl,--build-id=sha1',
                    '-Wl,--as-needed', '-I', str(include), str(ROOT / 'desktop/prompt/failure.c'),
                    str(ROOT / 'services/compat/way_audit_kernel.c'), '-o', str(lazy)],
                   check=True, env=build_env())
    code, text = judged(recorded(files, 'usr/lib/way-prompt/way-prompt-failure', as_debian(lazy.read_bytes())),
                        'guest-lazy')
    result('Debian: a recorded dynamic program bound lazily is refused by its row',
           code == 1 and 'usr/lib/way-prompt/way-prompt-failure: does not hold its policy row' in text
           and 'bind-now' in text, text[-600:])
    static_out = work / 'rows-static'
    subprocess.run(['prlimit', '--core=1:1', '--', 'sh', 'desktop/prompt/build.sh', f'OUT={static_out}',
                    f'KERNEL_SRC={KERNEL_SRC}'], cwd=ROOT, check=True, stdout=subprocess.DEVNULL,
                   env=build_env())
    static = as_debian((static_out / 'bin/way-prompt-failure').read_bytes())
    code, text = judged(recorded(files, 'usr/lib/way-prompt/way-prompt-failure', static), 'guest-static')
    result('Debian: a recorded static program whose row says dynamic is refused',
           code == 1 and 'usr/lib/way-prompt/way-prompt-failure: does not hold its policy row' in text
           and 'kind' in text, text[-600:])
    extra = programs['usr/lib/way-w1/agentd']
    code, text = judged(recorded(files, 'usr/lib/way-w1/extra', extra + b'\0'), 'guest-norow')
    result('Debian: a recorded program at a path no row names is refused',
           code == 1 and 'usr/lib/way-w1/extra: built in the guest but no row' in text, text[-600:])
    root = {path: data for path, data in files.items() if path != 'usr/lib/way-auditlog/way-auditlog'}
    root['etc/way/guest-built'] = guest_record({p: d for p, d in programs.items() if p in root}, gcc, rustc)
    code, text = judged(root, 'guest-missing-row')
    result('Debian: a program of the policy neither in the image nor in the record is refused',
           code == 1 and 'way-auditlog (/usr/lib/way-auditlog/way-auditlog): a program of the policy not recorded' in text,
           text[-600:])
    root = dict(files)
    root['etc/way/guest-built'] = files['etc/way/guest-built'].replace(b'# compiler gcc gcc (Debian ', b'# compiler gcc gcc (Debian 0')
    code, text = judged(root, 'guest-compiler-version')
    result('Debian: a recorded C compiler of another version than the image\'s libgcc-s1 is refused',
           code == 1 and 'is not the version of the image\'s libgcc-s1' in text, text[-600:])
    # The agentic image (services/agentic/image.sh, which checks it with --agentic): the caller's
    # word makes its manifest, its two programs and their rows required, and its package's text
    # the bytes of the commit the manifest names (rule A1: here the checkout's HEAD, so the disk's
    # table is made from that commit); without the word none of it may be on the disk.
    head = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                          check=True).stdout.strip()
    rows = image_check.load_policy()
    agentic = {path: as_debian((out / row['recipe'] / row['built']).read_bytes())
               for path, row in rows.items() if row['recipe'] == image_check.AGENTIC}
    text_files = image_check.agentic_expected(head)
    agentic_manifest = work / 'agentic.manifest'
    agentic_manifest.write_bytes(text_files[image_check.AGENTIC_RECORD])

    def judged_agentic(root, name, word=True):
        saved = COMMITS
        globals()['COMMITS'] = (head, saved[1])
        try:
            path = work / 'manifest-agentic-case'
            path.write_text(manifest.replace(f'outer_commit={saved[0]}', f'outer_commit={head}'))
            image = layout_disk(work, name, root, debian_boot(root))
        finally:
            globals()['COMMITS'] = saved
        code, text = run_check(image, 'standard', path, 'debian', agentic_manifest if word else None)
        image.unlink()
        return code, text

    root = {path: data for path, data in files.items() if path != image_check.BASE_ACTION}
    root[image_check.AI_WRAPPER] = QUESTION_AI
    root.update(agentic)
    root.update(text_files)
    root['etc/way/guest-built'] = guest_record(programs | agentic, gcc, rustc)
    code, text = judged_agentic(root, 'agentic-good')
    result('Debian agentic: the image with its two programs built in the guest passes',
           code == 0 and f'built={len(programs) + len(agentic)}' in text
           and f'agentic package: {len(text_files)} installed files are the commit' in text, text[-600:])
    drain = 'usr/lib/way-agentic/console-drain'
    lacking = {path: data for path, data in root.items() if path != drain}
    lacking['etc/way/guest-built'] = guest_record(programs | {p: d for p, d in agentic.items() if p != drain}, gcc, rustc)
    code, text = judged_agentic(lacking, 'agentic-lacking')
    result('Debian agentic: the image without its console drain is refused',
           code == 1 and 'console-drain (/usr/lib/way-agentic/console-drain): a program of the policy not recorded' in text,
           text[-600:])
    # The reviewer's stripped disk: the marker, both programs and their rows gone, the rest the
    # standard image's; checked as the agentic image it is refused.
    code, text = judged_agentic(dict(files), 'agentic-stripped')
    result('Debian agentic: a disk stripped of the agentic manifest, programs and rows is refused as the agentic image',
           code == 1 and 'the agentic image does not carry its package\'s manifest' in text
           and 'way-agentic (/usr/lib/way-agentic/way-agentic): a program of the policy not recorded' in text,
           text[-600:])
    code, text = judged_agentic(root, 'agentic-as-standard', word=False)
    result('Debian: the agentic image checked as a standard image is refused',
           code == 1 and 'the agentic package\'s manifest in an image that is not the agentic one' in text
           and 'a program of the agentic image in an image that is not it' in text, text[-600:])
    standard = {path: data for path, data in root.items() if path != image_check.AGENTIC_RECORD}
    code, text = judged(standard, 'agentic-in-standard')
    result('Debian: the agentic programs in an image that is not the agentic one are refused',
           code == 1 and 'a program of the agentic image in an image that is not it' in text, text[-600:])
    # Rule R1 on the agentic image: it keeps ai's own route to its package's client and gains no
    # route to the base client, neither named by the wrapper nor lying beside it.
    code, text = judged_agentic({**root, image_check.AI_WRAPPER: OLD_AI}, 'agentic-base-route')
    result('Debian agentic R1: the agentic image whose ai names the base action client is refused',
           code == 1 and "/usr/local/bin/ai: not the project's bytes" in text, text[-600:])
    bypass = QUESTION_AI[:QUESTION_AI.index(b'exec ')] + b'exec /bin/true\n'
    code, text = judged_agentic({**root, image_check.AI_WRAPPER: bypass}, 'agentic-bypass')
    result('Debian agentic R1: the agentic image whose ai wrapper runs /bin/true is refused',
           code == 1 and "/usr/local/bin/ai: not the project's bytes" in text
           and "shipment: question and action clients: /usr/local/bin/ai: not the project's bytes" in text,
           text[-600:])
    # The agentic client replaced by an executable that answers without a card: refused by the
    # route (the commit's bytes, the builder's word) and by rule A1, and by the shipment guard.
    code, text = judged_agentic({**root, ROUTE.AGENTIC_ACTION: b'#!/bin/sh\nexit 0\n'}, 'agentic-client-exit')
    result('Debian agentic R1: the agentic image whose client is replaced by exit 0 is refused',
           code == 1 and f"/{ROUTE.AGENTIC_ACTION}: not the project's bytes" in text
           and f"shipment: question and action clients: /{ROUTE.AGENTIC_ACTION}: not the project's bytes" in text,
           text[-600:])
    # The agentic route's files with their bytes and mode but not root's: refused by the route
    # and the shipment guard (an owner could rewrite them on the running system).
    agentic_client = root[ROUTE.AGENTIC_ACTION]
    for label, name, owner, data in (
            ('client owned by an ordinary account', ROUTE.AGENTIC_ACTION, (1000, 1000), agentic_client),
            ('client in an ordinary group', ROUTE.AGENTIC_ACTION, (0, 1000), agentic_client),
            ('ai wrapper owned by an ordinary account', image_check.AI_WRAPPER, (1000, 0), QUESTION_AI)):
        code, text = judged_agentic({**root, name: ('owner', *owner, 0o755, data)}, 'agentic-owner')
        wanted = f'/{name}: owner {owner[0]}:{owner[1]}, not 0:0'
        result(f'Debian agentic R1: the agentic image whose {label} is refused',
               code == 1 and f'way-packages: FAIL {wanted}' in text and f"shipment: question and action clients: {wanted}" in text,
               text[-600:])
    # The folders on the agentic route's way.
    moved = {name.replace('usr/lib/way-agentic/', 'usr/lib/way-agentic.real/', 1): data for name, data in root.items()}
    moved['usr/lib/way-agentic'] = ('symlink', 'way-agentic.real')
    for label, folder_plant, wanted in (
            ("client's folder in an ordinary group", {**root, 'usr/lib/way-agentic': ('folder', 0, 1000, 0o755)},
             '/usr/lib/way-agentic: owner 0:1000, not 0:0'),
            ('/usr/local writable by others', {**root, 'usr/local': ('folder', 0, 0, 0o757)},
             '/usr/local: mode 0757, writable by its group or others'),
            ("client's folder a link to a folder with the same files", moved, '/usr/lib/way-agentic: not a real folder')):
        code, text = judged_agentic(folder_plant, 'agentic-folder')
        result(f'Debian agentic R1: the agentic image whose {label} is refused',
               code == 1 and f'way-packages: FAIL {wanted}' in text and f"shipment: question and action clients: {wanted}" in text,
               text[-600:])
    code, text = judged_agentic({path: data for path, data in root.items() if path != ROUTE.AGENTIC_ACTION},
                                'agentic-no-client')
    result("Debian agentic R1: the agentic image without its package's explicit client is refused",
           code == 1 and f'/{ROUTE.AGENTIC_ACTION}: missing' in text, text[-600:])
    code, text = judged_agentic({**root, image_check.BASE_ACTION: files[image_check.BASE_ACTION]},
                                'agentic-base-client')
    result('Debian agentic R1: the base action client on the agentic image is refused',
           code == 1 and 'the base action client on the agentic image' in text, text[-600:])


def list_folder_cases(work):
    """The fresh-root builder's copy of the package lists into a root (image/debian/builder.sh,
    the script it writes to /run/way-copy-lists, run by the bootstrap's setup hook before the
    bootstrap tool reads the lists): the root's list folder must be exactly the record's names,
    each a regular file and not a link, beside APT's own lock, partial and auxfiles; an extra
    link, an extra file, or a listed name that is a link is refused."""
    text = (ROOT / 'image/debian/builder.sh').read_text()
    script = text[text.index("cat > /run/way-copy-lists <<'COPY'\n") + len("cat > /run/way-copy-lists <<'COPY'\n"):]
    script = script[:script.index('\nCOPY\n') + 1]
    assert script.count('"/var/lib/apt/lists/') == 2, 'the copy script reads the builder\'s lists in two places'
    source = work / 'builder-lists'
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir()
    names = ('a_InRelease', 'a_main_binary-amd64_Packages.xz')
    for name in names:
        (source / name).write_text(name + '\n')
    results = work / 'list-results'
    results.mkdir(exist_ok=True)
    (results / 'archive-list-files').write_text(''.join(name + '\n' for name in names))
    copy = work / 'copy-lists.sh'
    copy.write_text(script.replace('"/var/lib/apt/lists/', f'"{source}/'))

    def run(name, change):
        root = work / f'list-root-{name}'
        shutil.rmtree(root, ignore_errors=True)
        (root / 'var/lib/apt/lists/partial').mkdir(parents=True)
        (root / 'var/lib/apt/lists/auxfiles').mkdir()
        (root / 'var/lib/apt/lists/lock').write_text('')
        change(root / 'var/lib/apt/lists')
        done = subprocess.run(['sh', str(copy), str(root)], capture_output=True, text=True,
                              env=dict(os.environ, WAY_RESULTS=str(results)), timeout=60)
        shutil.rmtree(root)
        return done.returncode, done.stdout + done.stderr
    code, out = run('good', lambda lists: None)
    result('lists: the record\'s lists beside APT\'s lock, partial and auxfiles pass',
           code == 0 and 'exactly the proven set' in out, out)
    code, out = run('link', lambda lists: (lists / 'extra_Packages').symlink_to('/etc/hostname'))
    result('lists: an extra link in the root\'s list folder is refused',
           code == 1 and 'not exactly the proven set' in out and 'extra_Packages' in out, out)
    code, out = run('file', lambda lists: (lists / 'extra_Packages').write_text('x\n'))
    result('lists: an extra file in the root\'s list folder is refused',
           code == 1 and 'not exactly the proven set' in out, out)
    code, out = run('folder', lambda lists: (lists / 'extra').mkdir())
    result('lists: an extra folder in the root\'s list folder is refused',
           code == 1 and 'not exactly the proven set' in out, out)

    outside = work / 'list-outside'
    outside.write_text('outside\n')
    code, out = run('listed-link', lambda lists: (lists / names[0]).symlink_to(outside))
    result('lists: a link at a listed name is replaced by the list, its target left as it was',
           code == 0 and outside.read_text() == 'outside\n', out)


def payload_cases(work):
    """The staging check (check.py --payload, run by image/build.sh on Debian): a payload of
    sources and of the extension's tracked files passes; a file that begins as an ELF object or
    an object archive, a link, and any member of the extension that is not one of its tracked
    files is refused."""
    tracked = image_check.tracked_extension()
    outer = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()

    def staged(name, change, env=None):
        folder = work / f'payload-{name}'
        shutil.rmtree(folder, ignore_errors=True)
        (folder / 'src/services').mkdir(parents=True)
        (folder / 'src/services/a.c').write_text('int a;\n')
        (folder / 'kernel').mkdir()
        (folder / 'kernel/bzImage').write_bytes(b'MZ' + b'\0' * 62)
        (folder / 'guest').mkdir()
        (folder / 'manifest').write_text(f'format=1\nouter_commit={outer}\n')
        shutil.copyfile(ROOT / 'image/debian/THIRD-PARTY-NOTICES.tsv',
                        folder / 'guest/THIRD-PARTY-NOTICES.tsv')
        for member in tracked:
            (folder / 'extension' / member).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / 'desktop/extension' / member, folder / 'extension' / member)
        change(folder)
        done = subprocess.run([sys.executable, '-B', str(ROOT / 'image/packages/check.py'), '--payload', str(folder)],
                              capture_output=True, text=True, env=env)
        shutil.rmtree(folder)
        return done.returncode, done.stdout + done.stderr
    code, text = staged('good', lambda folder: None)
    result('staging: a payload of sources and the extension\'s tracked files passes',
           code == 0 and 'the extension holds its tracked files only' in text and bool(tracked), text)
    code, text = staged('missing-notices',
                        lambda folder: (folder / 'guest/THIRD-PARTY-NOTICES.tsv').unlink())
    result('staging: a missing third-party notice index is refused',
           code == 1 and 'the tracked notice index is not staged' in text, text)
    code, text = staged('changed-notices',
                        lambda folder: (folder / 'guest/THIRD-PARTY-NOTICES.tsv').write_bytes(b'changed\n'))
    result('staging: a changed third-party notice index is refused',
           code == 1 and 'the staged notice index differs from the committed file' in text, text)
    code, text = staged('bad-outer',
                        lambda folder: (folder / 'manifest').write_text('outer_commit=invalid\n'))
    result('staging: a manifest without one valid outer commit is refused',
           code == 1 and 'the staged manifest names no one outer commit' in text, text)

    # A dirty working-tree index that was staged by the builder must not stand
    # in for the file sealed by the outer commit.
    repo = work / 'notice-head-repo'
    committed_index = repo / 'image/debian/THIRD-PARTY-NOTICES.tsv'
    committed_index.parent.mkdir(parents=True)
    committed_index.write_bytes((ROOT / 'image/debian/THIRD-PARTY-NOTICES.tsv').read_bytes())
    subprocess.run(['git', 'init', '-q', str(repo)], check=True)
    subprocess.run(['git', '-C', str(repo), 'add', 'image/debian/THIRD-PARTY-NOTICES.tsv'], check=True)
    subprocess.run(['git', '-C', str(repo), '-c', 'user.name=fixture',
                    '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'seal notice'], check=True)
    sealed_commit = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
    committed_index.write_bytes(b'changed in working tree\n')
    dirty_stage = work / 'dirty-notice-stage'
    (dirty_stage / 'guest').mkdir(parents=True)
    (dirty_stage / 'manifest').write_text(f'format=1\nouter_commit={sealed_commit}\n')
    (dirty_stage / 'guest/THIRD-PARTY-NOTICES.tsv').write_bytes(committed_index.read_bytes())
    with mock.patch.object(image_check, 'ROOT', repo), \
            mock.patch.object(image_check, 'tracked_extension', return_value=set()):
        findings = image_check.staged_compiled(dirty_stage)
    result('staging: a dirty working-tree notice matching the stage is refused',
           ('guest/THIRD-PARTY-NOTICES.tsv',
            'the staged notice index differs from the committed file') in findings,
           str(findings))

    # The agentic recipe rechecks a payload made before HEAD moved. Its
    # manifest still names the commit that supplied the staged notice bytes.
    subprocess.run(['git', '-C', str(repo), 'add', 'image/debian/THIRD-PARTY-NOTICES.tsv'], check=True)
    subprocess.run(['git', '-C', str(repo), '-c', 'user.name=fixture',
                    '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'move head'], check=True)
    (dirty_stage / 'guest/THIRD-PARTY-NOTICES.tsv').write_bytes(
        subprocess.check_output(['git', '-C', str(repo), 'show',
                                 sealed_commit + ':image/debian/THIRD-PARTY-NOTICES.tsv']))
    (dirty_stage / 'agentic').mkdir()
    with mock.patch.object(image_check, 'ROOT', repo), \
            mock.patch.object(image_check, 'tracked_extension', return_value=set()), \
            mock.patch.object(image_check, 'agentic_members', return_value=set()):
        findings = image_check.staged_compiled(dirty_stage)
    result('staging: an agentic payload from its manifest commit passes after HEAD moves',
           not findings, str(findings))

    def pyc(folder):
        (folder / 'extension/helper.py').write_text('print(1)\n')
        (folder / 'extension/__pycache__').mkdir()
        (folder / 'extension/__pycache__/helper.cpython-313.pyc').write_bytes(
            b'\xf3\r\r\n' + b'\0' * 12 + b'\xe3' + b'\0' * 40)
    code, text = staged('case', pyc)
    result('staging: a bytecode file beside its source in the extension is refused',
           code == 1 and 'extension/__pycache__/helper.cpython-313.pyc: not a tracked file of desktop/extension' in text
           and 'extension/helper.py: not a tracked file' in text, text)
    code, text = staged('case', lambda folder: (folder / 'extension/module.wasm').write_bytes(b'\0asm\x01\0\0\0'))
    result('staging: a WebAssembly file in the extension is refused',
           code == 1 and 'extension/module.wasm: not a tracked file of desktop/extension' in text, text)
    code, text = staged('case', lambda folder: (folder / 'extension' / sorted(tracked)[0]).unlink())
    result('staging: a tracked file of the extension missing is refused',
           code == 1 and 'a tracked file of desktop/extension that is not staged' in text, text)
    code, text = staged('case', lambda folder: shutil.rmtree(folder / 'extension'))
    result('staging: a payload without the extension folder is refused',
           code == 1 and all(f'extension/{member}: a tracked file of desktop/extension that is not staged' in text
                             for member in tracked), text)
    members = image_check.agentic_members()

    def agentic(folder):
        for member in members:
            (folder / 'agentic' / member).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / 'services/agentic' / member, folder / 'agentic' / member)
    code, text = staged('case', agentic)
    result('staging: the agentic image\'s payload with its tracked runtime files passes', code == 0, text)
    code, text = staged('case', lambda folder: (agentic(folder),
                                                (folder / 'agentic/examples/host.wasm').write_bytes(b'\0asm\x01\0\0\0')))
    result('staging: a WebAssembly file among the agentic examples is refused',
           code == 1 and 'agentic/examples/host.wasm: not a tracked file of services/agentic' in text, text)
    code, text = staged('case', lambda folder: (agentic(folder), (folder / 'agentic/way-action').unlink()))
    result('staging: a runtime file of the agentic image missing is refused',
           code == 1 and 'agentic/way-action: a tracked file of services/agentic that is not staged' in text, text)
    code, text = staged('case', lambda folder: None, env=dict(os.environ, PATH='/nonexistent'))
    result('staging: with no git to list the extension\'s tracked files the check fails closed',
           code == 1 and 'the tracked files of desktop/extension cannot be listed' in text, text)
    for name, change, expected in (
            ('a program of the build machine in bin/',
             lambda folder: ((folder / 'bin').mkdir(), (folder / 'bin/agentd').write_bytes(elf(salt=b'host'))),
             'bin/agentd: an ELF object'),
            ('an object file among the sources',
             lambda folder: (folder / 'src/services/a.o').write_bytes(elf(interpreter=None, salt=b'obj')),
             'src/services/a.o: an ELF object'),
            ('an archive among the sources',
             lambda folder: (folder / 'src/services/liba.a').write_bytes(b'!<arch>\n'),
             'src/services/liba.a: an archive of objects'),
            ('a link among the sources',
             lambda folder: (folder / 'src/services/b.c').symlink_to('a.c'),
             'src/services/b.c: not a regular file')):
        code, text = staged('case', change)
        result(f'staging: {name} is refused', code == 1 and expected in text, text)
DIVERSIONS = ('/lib/x86_64-linux-gnu/libfixture.so.1\n/lib/x86_64-linux-gnu/libfixture.so.1.usr-is-merged\n'
              'usr-is-merged\n/usr/share/doc/libc6/help.txt\n/usr/share/doc/libc6/help.txt.libc6-tiny\nlibc6\n'
              '/etc/issue\n/etc/issue.distrib\nwaylinux-base-files\n')


def debian_disk(work, name, root_files, boot_files=None):
    """A Debian image of this base's layout (image/debian/layout's form, small): the root, and the
    boot partition with GRUB's BIOS modules unless boot_files are given."""
    DEBIAN_LAYOUT.write_text(DEBIAN_LAYOUT_TEXT)
    return layout_disk(work, name, root_files, boot_files if boot_files is not None else debian_boot(root_files))


def debian_boot(files):
    """The boot partition of a Debian fresh root: GRUB's BIOS modules."""
    return {'grub/i386-pc/normal.mod': files['usr/lib/grub/i386-pc/normal.mod']}


def debian_cases(work):
    """The Debian base's judge (check.py --base debian): a good image passes; each wrong one fails
    for its own reason, and an image of the default base is not taken for one."""
    DEBIAN_LAYOUT.write_text(DEBIAN_LAYOUT_TEXT)
    files, manifest, _, _, _, _ = debian_guest_tree(work)
    boot = debian_boot(files)
    manifest_path = work / 'manifest-debian'
    manifest_path.write_text(manifest)
    good = layout_disk(work, 'debian-good', files, boot)
    code, text = run_check(good, 'standard', manifest_path, 'debian')
    result('Debian: good image passes', code == 0 and 'base=debian' in text and 'built=' in text, text[-400:])
    code, text = run_check(good, 'standard', manifest_path)
    result('Debian: no base selector checks the Debian image', code == 0 and 'base=debian' in text, text[-400:])
    code, text = run_check(good, 'standard', manifest_path, 'ubuntu')
    result('the earlier base, named, is refused and the removal said',
           code != 0 and 'refused' in text and 'have left the tree' in text and 'PASS' not in text, text[-400:])
    sources = 'etc/apt/sources.list.d/debian.sources'
    seal = 'etc/way/archive-snapshot'
    sealed = files[seal].decode()
    first = re.search(r'^([0-9a-f]{64})  (\S+)$', sealed, re.M)
    other = '0' * 64 if first[1] != '0' * 64 else '1' * 64
    text_of = files[sources].decode()
    security = text_of[text_of.index('\nTypes: deb\nURIs: https://snapshot.debian.org/archive/debian-security'):]
    cases = [
        ('Debian: old desktop dialog program', 'usr/lib/way-w1/way-desktop-presenter',
         'old dialog', 'old desktop approval dialog'),
        ('Debian: renamed desktop consent client', 'usr/share/gnome-shell/extensions/way-desktop@waylinux/extension.js',
         "connect('/run/way-desktop/presenter.sock')", 'old desktop approval socket'),
        ('Debian: the security archive\'s entry missing', sources, text_of.replace(security, '\n'),
         'does not name the snapshot'),
        ('Debian: an archive entry enabled', sources, text_of.replace('Enabled: no\n', '', 1), 'entry is enabled'),
        ('Debian: a kernel pin other than the tracked one', image_check.BOOT_PIN,
         (ROOT / 'image/debian/way-boot.pref').read_text() + '# changed\n', 'image/debian/way-boot.pref'),
        ('Debian: a file of the cloud image left in /etc', 'etc/cloud-release', 'ID=genericcloud\n',
         'files of the cloud image remain in /etc'),
        ('Debian: a compiled Python file without its source', 'usr/share/netplan/netplan_cli/__pycache__/cli.cpython-313.pyc',
         'compiled', 'compiled Python files without their source'),
        ('Debian: a refused package installed', 'var/lib/dpkg/status',
         files['var/lib/dpkg/status'].decode() + 'Package: cloud-init\nStatus: install ok installed\nVersion: 1\n\n',
         'refused packages installed'),
        ('Debian: the seal records one index at another digest than its pin', seal,
         sealed.replace(first[0], f'{other}  {first[2]}'), 'not its pin'),
        ('Debian: the seal records no digest of one pinned index', seal,
         sealed.replace(first[0] + '\n', ''), 'records no digest of the pinned index'),
        ('Debian: the seal records an index that no pin names', seal,
         sealed + f'{first[1]}  {first[2].replace("_dists_", "_dists_x")}\n', 'that no pin names'),
        # N5: nothing of the builder or of the bootstrap tool.
        ('Debian N5: the builder\'s host name', 'etc/hostname', 'way-instance\n', 'not the brand'),
        ('Debian N5: the builder\'s host name in etc/hosts', 'etc/hosts', '127.0.1.1 way-instance\n',
         'host name is in etc/hosts'),
        ('Debian N5: a resolver file, not the link', 'etc/resolv.conf', 'nameserver 10.0.2.3\n', 'etc/resolv.conf is not the link'),
        ('Debian N5: a machine-id', 'etc/machine-id', '0123456789abcdef0123456789abcdef\n', 'machine-id is not there and empty'),
        ('Debian N5: an SSH host key', 'etc/ssh/ssh_host_ed25519_key', 'key\n', 'SSH host keys'),
        ('Debian N5: the cloud account', 'etc/passwd', 'root:x:0:0::/root:/bin/sh\ndebian:x:1000:1000::/nonexistent:/bin/sh\n',
         'account debian'),
        ('Debian N5: the bootstrap tool\'s settings', 'etc/apt/apt.conf.d/99mmdebstrap', 'Apt::Install-Recommends "0";\n',
         'files of the builder or of the bootstrap tool'),
        ('Debian N5: the builder\'s resolver backup', 'etc/.resolv.conf.systemd-resolved.bak', 'nameserver 10.0.2.3\n',
         'files of the builder or of the bootstrap tool'),
        ('Debian N5: an /etc file naming the builder\'s root partition', 'etc/default/grub.d/10_cloud.cfg',
         'GRUB_FORCE_PARTUUID=c22cbf12-3ed0-418c-bdd9-35c3c3173b96\n', 'name the builder\'s root partition'),
        # N2: every package file as its package installed it.
        ('Debian N2: a package\'s plain file changed', 'usr/share/doc/libc6/copyright', 'fixture copyright, changed\n',
         'differ from what their package installed'),
        ('Debian N2: a file another package diverted is not at the diverted place', 'var/lib/dpkg/diversions',
         DIVERSIONS + '/usr/lib/grub/i386-pc/normal.mod\n/usr/lib/grub/i386-pc/normal.mod.diverted\nlibc6\n',
         'files packages installed are missing'),
        ('Debian N2: a configuration file changed, not one of this project\'s edits',
         'etc/ld.so.conf.d/x86_64-linux-gnu.conf', '/opt/elsewhere\n', 'differ from what their package installed'),
        # A diverted configuration file is judged at the diverted place (base-files' /etc/issue,
        # which waylinux-base-files diverts): changed there, or the diversion gone, is refused.
        ('Debian N2: a diverted configuration file changed at its diverted place', 'etc/issue.distrib',
         'Debian GNU/Linux 13 (edited)\n', 'differ from what their package installed'),
        ('Debian N2: a configuration file whose diversion is not recorded', 'var/lib/dpkg/diversions',
         DIVERSIONS.replace('/etc/issue\n/etc/issue.distrib\nwaylinux-base-files\n', ''),
         'differ from what their package installed'),
        # N6: the package database is the bootstrap's.
        ('Debian N6: a file list of no installed package', 'var/lib/dpkg/info/purged-thing.list', '/.\n',
         'file lists of no installed package'),
        # Where AppArmor loads its policy at boot: a profile no package ships and
        # image/debian/root-files does not name (the image-flush control's test profile).
        ('Debian: a profile of no package in /etc/apparmor.d', 'etc/apparmor.d/way-test-who',
         'profile who /usr/bin/who {}\n', 'files of /etc/apparmor.d that no package owns'),
    ]
    for name, path, text_new, expected in cases:
        root = dict(files)
        root[path] = text_new.encode()
        image = layout_disk(work, 'debian-case', root, boot)
        code, text = run_check(image, 'standard', manifest_path, 'debian')
        result(name, code == 1 and expected in text, text[-400:])
        image.unlink()
    # A file of /etc/apparmor.d that image/debian/root-files names (apparmor's local overrides).
    root = dict(files)
    root['etc/apparmor.d/local/usr.bin.example'] = b''
    image = layout_disk(work, 'debian-case', root, boot)
    code, text = run_check(image, 'standard', manifest_path, 'debian')
    result('Debian: a local override root-files names in /etc/apparmor.d passes', code == 0, text[-400:])
    image.unlink()
    # A compiled file's source counts only as a regular file of the image, or a link that resolves
    # inside it to one.
    fixture = 'usr/lib/python3/dist-packages/way_fixture/'
    link_cases = [
        ('a dangling link', {'etc/python3.13/sitecustomize.py': None}),
        ('a link to a folder', {fixture + 'r.py': ('symlink', '/etc/python3/real')}),
        ('a link to itself', {fixture + 'r.py': ('symlink', 'r.py')}),
        ('a folder of its name', {fixture + 'm.py': None, fixture + 'm.py/inner': b'x\n'}),
    ]
    for name, change in link_cases:
        root = dict(files)
        for path, data in change.items():
            if data is None:
                del root[path]
            else:
                root[path] = data
        image = layout_disk(work, 'debian-case', root, boot)
        code, text = run_check(image, 'standard', manifest_path, 'debian')
        result(f'Debian: a compiled Python file whose source is {name}',
               code == 1 and 'compiled Python files without their source' in text, text[-400:])
        image.unlink()
    root = dict(files)
    del root[sorted(path for path in files if path.startswith('var/lib/dpkg/info/') and path.endswith('.list'))[0]]
    image = layout_disk(work, 'debian-case', root, boot)
    code, text = run_check(image, 'standard', manifest_path, 'debian')
    result('Debian N6: a package without its file list', code == 1 and 'packages without their file list' in text, text[-400:])
    image.unlink()
    # N2: dpkg's remove-on-upgrade records, taken only as image/debian/conffile-removals names them.
    status = files['var/lib/dpkg/status'].decode()
    ldso = 'etc/ld.so.conf.d/x86_64-linux-gnu.conf'
    digest = hashlib.md5(files[ldso]).hexdigest()
    flag_cases = (
        ('an ordinary configuration file removed and its status line given the flag (review round 5)',
         {ldso: None}, status.replace(f' /{ldso} {digest}\n', f' /{ldso} {digest} remove-on-upgrade\n'),
         f'{ldso} (libc6): recorded as remove-on-upgrade, not one of image/debian/conffile-removals'),
        ('a listed removal that is there', {'etc/sysctl.conf': b'# left over\n'}, status,
         'etc/sysctl.conf (procps): its package removes it, and it is there'),
        ('an unlisted path with the flag, its file there', {'etc/hostname-flagged': b'x\n'},
         status.replace(' /etc/sysctl.conf newconffile remove-on-upgrade\n',
                        ' /etc/sysctl.conf newconffile remove-on-upgrade\n /etc/hostname-flagged newconffile remove-on-upgrade\n'),
         'etc/hostname-flagged (procps): recorded as remove-on-upgrade, not one of'),
        ('a listed removal whose installed package records it without the flag', {},
         status.replace(' /etc/sysctl.conf newconffile remove-on-upgrade\n', ''),
         'etc/sysctl.conf (procps): image/debian/conffile-removals names it, and the installed package does not'),
    )
    assert all(text != status for name, _, text, _ in flag_cases if name != 'a listed removal that is there')
    for name, change, text_new, expected in flag_cases:
        root = dict(files)
        for path, data in change.items():
            if data is None:
                del root[path]
            else:
                root[path] = data
        root['var/lib/dpkg/status'] = text_new.encode()
        image = layout_disk(work, 'debian-case', root, boot)
        code, text = run_check(image, 'standard', manifest_path, 'debian')
        result(f'Debian N2: {name} is refused', code == 1 and expected in text, text[-500:])
        image.unlink()
    # N2 rejects an ordinary missing conffile; the shipment rule also requires
    # the builder's one listed GDM edit to be present with its exact bytes.
    for name, path, expected in (
            ('a configuration file absent', 'etc/ld.so.conf.d/x86_64-linux-gnu.conf',
             'files packages installed are missing'),
            ('the builder-edited configuration file absent', 'etc/gdm3/daemon.conf',
             'shipment: edited Debian conffile missing')):
        root = {key: value for key, value in files.items() if key != path}
        image = layout_disk(work, 'debian-case', root, boot)
        code, text = run_check(image, 'standard', manifest_path, 'debian')
        result(f'Debian N2: {name} is refused', code == 1 and expected in text and path in text,
               text[-400:])
        image.unlink()
    # N4: the disk is the tracked layout's, byte for byte.
    image = disk(work, 'debian-old-layout', files, None, root_megabytes=GUEST_TREE_ROOT_MEGABYTES)
    code, text = run_check(image, 'standard', manifest_path, 'debian')
    result('Debian N4: a disk without a boot partition is not this base\'s layout',
           code == 1 and "not this base's layout" in text, text[-400:])
    image.unlink()
    old_files, old_boot, _ = good_tree()
    old_image = disk(work, 'earlier-base', old_files, old_boot)
    code, text = run_check(old_image, 'standard', manifest_path, 'debian')
    result('Debian: an image of the earlier base fails the Debian judge', code == 1, text[-400:])
    old_image.unlink()
    image = layout_disk(work, 'debian-gap', files, boot, gap=b'gap' * 100)
    code, text = run_check(image, 'standard', manifest_path, 'debian')
    result('Debian N4: data between the table and the partitions', code == 1 and 'data outside the partitions' in text,
           text[-400:])
    image.unlink()
    other = manifest_path.with_name('manifest-debian-other')
    other.write_text(manifest.replace(f'kernel_commit={COMMITS[1]}', 'kernel_commit=' + 'c' * 40))
    image = layout_disk(work, 'debian-good', files, boot)
    code, text = run_check(image, 'standard', other, 'debian')
    result('Debian N4: a table written for other commits (after the guest, by another writer)',
           code == 1 and 'partition table is not the one' in text, text[-400:])
    image.unlink()


def check_cases(work):
    files, manifest, _, _, _, _ = debian_guest_tree(work)
    boot = None
    manifest_path = work / 'manifest'
    manifest_path.write_text(manifest)
    code, text = run_check(debian_disk(work, 'good', files, boot), 'standard', manifest_path)
    result('good image passes', code == 0 and 'way-packages: PASS' in text and 'built=' in text, text)
    uefi_files, _manifest, _, _, _, _ = debian_guest_tree(work, 'uefi')
    code, text = run_check(debian_disk(work, 'uefi', uefi_files, None), 'uefi', manifest_path)
    result('good uefi image passes', code == 0, text)
    code, text = run_check(work / 'good.qcow2', 'uefi', manifest_path)
    result('standard image judged as uefi fails', code == 1 and 'differ from preview.list' in text, text)

    names = kind_names('standard')
    status = files['var/lib/dpkg/status'].decode()

    def mutate(change):
        root, boot_files = copy.deepcopy(files), copy.deepcopy(boot)
        change(root, boot_files)
        return root, boot_files

    def replace(path, old, new):
        def change(root, _):
            assert old in root[path].decode(), (path, old)
            root[path] = root[path].decode().replace(old, new, 1).encode()
        return change

    def add(path, data):
        def change(root, _):
            root[path] = data
        return change

    def remove(path):
        def change(root, _):
            del root[path]
        return change

    first = names[0]
    cases = [
        ('old desktop dialog program', add('usr/lib/way-w1/way-desktop-presenter', b'old dialog'),
         'old desktop approval dialog'),
        ('old desktop dialog in package list', add('var/lib/dpkg/info/example.list',
                                                  b'/usr/lib/way-w1/way-desktop-presenter\n'),
         'package lists old desktop approval dialog'),
        ('renamed desktop consent service', add('etc/systemd/system/renamed.service',
                                               b'[Service]\nExecStart=/usr/local/bin/renamed /run/way-desktop/presenter.sock\n'),
         'old desktop approval socket'),
        ('renamed desktop presenter program', add('usr/local/bin/renamed',
                                                 elf(salt=b'way-desktop-presenter')),
         'old desktop approval interface in a program'),
        ('extra refused package', add('var/lib/dpkg/status',
                                      (status + 'Package: cloud-init\nStatus: install ok installed\n'
                                       'Version: 2\n\n').encode()), 'refused packages installed'),
        ('missing listed package', replace('var/lib/dpkg/status',
                                           f'Package: {first}\nStatus: install ok installed\n',
                                           f'Package: {first}-gone\nStatus: install ok installed\n'),
         'differ from preview.list'),
        ('package left as configuration', replace('var/lib/dpkg/status', 'install ok installed',
                                                  'deinstall ok config-files'), 'not plainly installed'),
        ('package record differs', replace('etc/way/distribution-packages', '\t1.0-0', '\t9'),
         'distribution-packages differs'),
        ('archive entry enabled', replace('etc/apt/sources.list.d/debian.sources', 'Enabled: no\n', ''), 'entry is enabled'),
        ('archive entry live', replace('etc/apt/sources.list.d/debian.sources', 'URIs: https://snapshot.debian.org', 'URIs: https://deb.debian.org'),
         'does not name the snapshot'),
        ('second archive entry', add('etc/apt/sources.list.d/extra.list', b'deb http://x y z\n'),
         'other archive entries'),
        ('kernel pin altered', replace(image_check.BOOT_PIN, 'Pin-Priority: -1', 'Pin-Priority: 500'),
         'way-boot.pref is missing or not the project'),
        ('preference of no owner', add('etc/apt/preferences.d/extra.pref',
                                       b'Package: *\nPin: release a=x\nPin-Priority: 1001\n'),
         'APT preferences of no owner'),
        ('legacy archive line', add('etc/apt/sources.list', b'deb http://x y z\n'),
         'sources.list has an entry'),
        ('refusal missing', remove(image_check.PREFERENCES), 'APT preference'),
        ('refusal short', replace(image_check.PREFERENCES, 'cloud-init ', ''), 'APT preference'),
        ('indexes shipped', add('var/lib/apt/lists/x_Packages', b'Package: a\n'), 'indexes are shipped'),
        ('snapshot record differs', replace('etc/way/archive-snapshot', 'snapshot=2', 'snapshot=1'),
         'records snapshot'),
        ('kind record differs', replace('etc/way/archive-snapshot', 'kind=standard', 'kind=uefi'),
         'another kind'),
        ('host library copied', add('opt/way-ask/lib/libc.so.6', files['usr/lib/x86_64-linux-gnu/libc.so.6']),
         'where build-machine files'),
        ('host TPM copied', add('usr/lib/way-image/tpm/swtpm', elf(salt=b'swtpm')), 'where build-machine files'),
        ('foreign program', add('usr/local/bin/hostcopy', elf(salt=b'host')), 'of no package'),
        ('changed package file', add('usr/lib/x86_64-linux-gnu/libc.so.6', elf(salt=b'other libc')),
         'differs from the file its package installed'),
        ('guest program changed', add('opt/way-ask/bin/ai', elf(('libcurl.so.4',), salt=b'x')),
         'of no package'),
        ('guest program missing', remove('opt/way-ask/bin/ai'), 'recorded as built in the guest but missing'),
        ('non-program under /opt', add('opt/way-ask/share/data', b'data'), 'built from staged sources'),
        ('kernel exposure settings missing', remove(image_check.EXPOSURE), 'missing or not the project'),
        ('kernel exposure settings changed', replace(image_check.EXPOSURE, 'kptr_restrict = 2', 'kptr_restrict = 0'),
         'missing or not the project'),
        ('kernel exposure overridden later', add('usr/lib/sysctl.d/99-zz.conf', b'-kernel/kptr_restrict=0\n'),
         "sets ['kernel.kptr_restrict'] after"),
        ('kernel exposure overridden by sysctl.conf', add('etc/sysctl.conf', b'kernel.yama.ptrace_scope = 0\n'),
         "sets ['kernel.yama.ptrace_scope'] after"),
        # Rule R1 checks the ordinary wrappers and each profile's explicit client independently.
        ('R1: standard image without an action route (before the base client)',
         lambda root, _: (root.__setitem__(image_check.AI_WRAPPER, QUESTION_AI),
                          root.__delitem__(image_check.BASE_ACTION)),
         '/usr/lib/way-image/way-action: missing'),
        ('R1: base action client missing', remove(image_check.BASE_ACTION), '/usr/lib/way-image/way-action: missing'),
        ('R1: base action client changed', replace(image_check.BASE_ACTION, '[ "$3" = way-w1-harmless ]', 'true'),
         "/usr/lib/way-image/way-action: not the project's bytes"),
        ('R1: base action client a link to /bin/true', add(image_check.BASE_ACTION, ('symlink', '/bin/true')),
         '/usr/lib/way-image/way-action: not a regular file'),
        ('R1: base action client not executable',
         add(image_check.BASE_ACTION, ('mode', 0o644, (ROOT / 'image/guest/way-action').read_bytes())),
         '/usr/lib/way-image/way-action: mode 0644'),
        ('R1: question wrapper has the former action override',
         replace(image_check.AI_WRAPPER, 'exec ', 'export WAY_ACTION_CLIENT=/usr/lib/way-image/way-action\nexec '),
         "/usr/local/bin/ai: not the project's bytes"),
        ('R1: ai wrapper names another action client',
         replace(image_check.AI_WRAPPER, 'exec ', 'export WAY_ACTION_CLIENT=/var/tmp/way-action\nexec '),
         "/usr/local/bin/ai: not the project's bytes"),
        ('R1: ai wrapper names the client twice',
         replace(image_check.AI_WRAPPER, 'exec ', 'export WAY_ACTION_CLIENT=/usr/lib/way-image/way-action\nexec '),
         "/usr/local/bin/ai: not the project's bytes"),
        ('R1: ai wrapper names the client after it runs ai',
         add(image_check.AI_WRAPPER, QUESTION_AI + b'export WAY_ACTION_CLIENT=/usr/lib/way-image/way-action\n'),
         "/usr/local/bin/ai: not the project's bytes"),
        # The cross-review's bypass and its kin: the exact client line, then anything but ai.
        ('R1: ai wrapper names the client, then exec /bin/true',
         replace(image_check.AI_WRAPPER, 'exec /usr/lib/way-w1/way-launch ordinary /opt/way-ask/bin/ai "$@"',
                 'exec /bin/true'),
         "/usr/local/bin/ai: not the project's bytes"),
        ('R1: ai wrapper names the client, exits, then runs ai',
         replace(image_check.AI_WRAPPER, 'exec ', 'exit 0\nexec '), "/usr/local/bin/ai: not the project's bytes"),
        ('R1: ai wrapper runs ai without the launcher',
         replace(image_check.AI_WRAPPER, '/usr/lib/way-w1/way-launch ordinary ', ''),
         "/usr/local/bin/ai: not the project's bytes"),
        ('R1: ai wrapper overrides the client for ai',
         replace(image_check.AI_WRAPPER, 'exec ', 'WAY_ACTION_CLIENT=/bin/true exec '),
         "/usr/local/bin/ai: not the project's bytes"),
        ('R1: ai wrapper a link to ai', add(image_check.AI_WRAPPER, ('symlink', '/opt/way-ask/bin/ai')),
         '/usr/local/bin/ai: not a regular file'),
        ('R1: ai wrapper group-writable', add(image_check.AI_WRAPPER, ('mode', 0o775, QUESTION_AI)),
         '/usr/local/bin/ai: mode 0775'),
        ('R1: desktop Ask entry runs /bin/true', add(ROUTE.ASK_WRAPPER, b'#!/bin/sh\nexec /bin/true\n'),
         "/usr/lib/way-desktop/ask: not the project's bytes"),
        ('R1: an ai ahead of the wrapper in PATH', add('usr/local/sbin/ai', ('symlink', '/bin/true')),
         '/usr/local/sbin/ai: an `ai` ahead of'),
        ('R1: ai wrapper missing', remove(image_check.AI_WRAPPER), '/usr/local/bin/ai: missing'),
        # Each route file with the project's bytes and mode 0755 but not root's: an ordinary
        # account's, root's with another group, an id whose low 16 bits are 0.
        ('R1: ai wrapper owned by an ordinary account',
         add(image_check.AI_WRAPPER, ('owner', 1000, 1000, 0o755, QUESTION_AI)),
         "shipment: question and action clients: /usr/local/bin/ai: owner 1000:1000, not 0:0"),
        ('R1: ai wrapper in an ordinary group',
         add(image_check.AI_WRAPPER, ('owner', 0, 1000, 0o755, QUESTION_AI)),
         '/usr/local/bin/ai: owner 0:1000, not 0:0'),
        ('R1: base action client owned by an ordinary account',
         add(image_check.BASE_ACTION, ('owner', 1000, 0, 0o755, ROUTE.base_client())),
         '/usr/lib/way-image/way-action: owner 1000:0, not 0:0'),
        ('R1: base action client owned by user 65536',
         add(image_check.BASE_ACTION, ('owner', 65536, 0, 0o755, ROUTE.base_client())),
         '/usr/lib/way-image/way-action: owner 65536:0, not 0:0'),
        ('R1: desktop Ask entry in an ordinary group',
         add(ROUTE.ASK_WRAPPER, ('owner', 0, 1000, 0o755, ROUTE.ASK)),
         '/usr/lib/way-desktop/ask: owner 0:1000, not 0:0'),
        # The folders on the route's way: each a real folder, root's, not writable by its group or
        # others (its files untouched: the project's bytes, mode and owner).
        ('R1: /usr/local/bin owned by an ordinary account', add('usr/local/bin', ('folder', 1000, 1000, 0o755)),
         "shipment: question and action clients: /usr/local/bin: owner 1000:1000, not 0:0"),
        ('R1: /usr/lib/way-image writable by its group', add('usr/lib/way-image', ('folder', 0, 0, 0o775)),
         '/usr/lib/way-image: mode 0775, writable by its group or others'),
        ('R1: the root folder writable by all, sticky', add('', ('folder', 0, 0, 0o1777)),
         "shipment: question and action clients: /: mode 1777, writable by its group or others"),
        ('R1: /usr in an ordinary group', add('usr', ('folder', 0, 1000, 0o755)), '/usr: owner 0:1000, not 0:0'),
        ('R1: /usr/local/sbin there and writable by all', add('usr/local/sbin', ('folder', 0, 0, 0o777)),
         '/usr/local/sbin: mode 0777, writable by its group or others'),
        ("R1: the agentic client's folder made by an ordinary account on the standard image",
         add('usr/lib/way-agentic', ('folder', 1000, 1000, 0o755)), '/usr/lib/way-agentic: owner 1000:1000, not 0:0'),
        ('R1: /usr/lib/way-image a link to a folder with the same files',
         lambda root, _: (root.update({name.replace('usr/lib/way-image/', 'usr/lib/way-image.real/', 1): root.pop(name)
                                       for name in [name for name in root if name.startswith('usr/lib/way-image/')]}),
                          root.__setitem__('usr/lib/way-image', ('symlink', 'way-image.real'))),
         "shipment: question and action clients: /usr/lib/way-image: not a real folder"),
        # A standard image swapped whole to the agentic route (its wrapper and client): the
        # builder's word, not the wrapper, gives the kind; the route and the shipment guard refuse.
        ('R1: standard image swapped to the agentic wrapper and client',
         lambda root, _: (root.__setitem__(image_check.AI_WRAPPER, QUESTION_AI),
                          root.__delitem__(image_check.BASE_ACTION),
                          root.__setitem__(ROUTE.AGENTIC_ACTION, (ROOT / 'services/agentic/way-action').read_bytes())),
         "shipment: question and action clients: /usr/lib/way-image/way-action: missing"),
    ]
    unowned = elf(('libhost.so.1',))
    cases.append(('guest program needs a host library',
                  lambda root, _: (root.__setitem__('opt/way-ask/bin/ai', unowned),
                                   root.__setitem__('etc/way/guest-built', root['etc/way/guest-built'].replace(
                                       hashlib.sha256(files['opt/way-ask/bin/ai']).hexdigest().encode(),
                                       hashlib.sha256(unowned).hexdigest().encode()))),
                  'against the target row: kind needed'))
    mocked = files['opt/way-ask/bin/ai'] + b'[mock] reverse='
    cases.append(('guest program with the answer test double',
                  lambda root, _: (root.__setitem__('opt/way-ask/bin/ai', mocked),
                                   root.__setitem__('etc/way/guest-built', root['etc/way/guest-built'].replace(
                                       hashlib.sha256(files['opt/way-ask/bin/ai']).hexdigest().encode(),
                                       hashlib.sha256(mocked).hexdigest().encode()))),
                  'test double or test credential in opt/way-ask/bin/ai'))
    own_loader = elf(('libc.so.6',), interpreter=b'/opt/way-ask/lib/ld-linux-x86-64.so.2')
    cases.append(('guest program on its own loader',
                  lambda root, _: (root.__setitem__('opt/way-ask/bin/ai', own_loader),
                                   root.__setitem__('etc/way/guest-built', root['etc/way/guest-built'].replace(
                                       hashlib.sha256(files['opt/way-ask/bin/ai']).hexdigest().encode(),
                                       hashlib.sha256(own_loader).hexdigest().encode()))),
                  'against the target row: kind loader'))
    cases.append(('foreign program under boot/grub',
                  lambda root, _: root.__setitem__('boot/grub/i386-pc/extra.mod', elf(salt=b'boot')),
                  'boot/grub/i386-pc/extra.mod: a program file of no package'))
    for index, (name, change, expected) in enumerate(cases):
        root, boot_files = mutate(change)
        image = debian_disk(work, f'case{index}', root, boot_files)
        code, text = run_check(image, 'standard', manifest_path)
        result(name, code == 1 and expected in text, text[-400:])
        image.unlink()
    for name, names_change, label, expected in (
            ('cloud image partition name', {'root': 'cloudimg-rootfs'}, 'waylinux-root', 'cloud image'),
            ('unnamed EFI partition', {'esp': ''}, 'waylinux-root', 'is named'),
            ('cloud image root label', {}, 'cloudimg-rootfs', 'cloud image')):
        wanted = {kind: reproducible.PARTITION_NAMES[guid] for kind, guid in SFDISK_TYPES.items()}
        wanted.update(names_change)
        image = disk(work, 'layout', files, boot, names=wanted, root_label=label,
                     root_megabytes=GUEST_TREE_ROOT_MEGABYTES)
        code, text = run_check(image, 'standard', manifest_path)
        result(name, code == 1 and expected in text, text[-400:])
        image.unlink()
    return work / 'good.qcow2', work / 'uefi.qcow2'


def gpt_copies(raw):
    sectors = raw.stat().st_size // 512
    with raw.open('rb') as stream:
        stream.seek(512)
        primary = stream.read(512)
        backup_lba, entries, count, crc = reproducible.gpt_header(primary, sectors, 1)
        stream.seek(backup_lba * 512)
        backup = stream.read(512)
        _, backup_entries, _, backup_crc = reproducible.gpt_header(backup, sectors, backup_lba)
        stream.seek(entries * 512)
        table = stream.read(count * 128)
        stream.seek(backup_entries * 512)
        backup_table = stream.read(count * 128)
    assert crc == backup_crc == zlib.crc32(table) and table == backup_table
    rows = {}
    for index in range(count):
        entry = table[index * 128:(index + 1) * 128]
        if entry[:16] != b'\0' * 16:
            rows[uuid.UUID(bytes_le=entry[:16])] = (uuid.UUID(bytes_le=entry[16:32]),
                                                    entry[56:128].decode('utf-16le').rstrip('\0'))
    return primary[56:72], rows


def naming_case(work):
    local = ROOT / 'local/tmp/way-packages'
    local.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='gpt-', dir=local) as name:
        folder = Path(name)
        cloud = {'root': 'cloudimg-rootfs', 'boot': '', 'bios': '', 'esp': ''}
        files, boot, _ = good_tree()
        image = disk(work, 'cloud', files, boot, names=cloud)
        raws = []
        for index, commits in enumerate((('a' * 40, 'b' * 40), ('a' * 40, 'b' * 40), ('c' * 40, 'b' * 40))):
            raw = folder / f'disk{index}.raw'
            subprocess.run(['qemu-img', 'convert', '-O', 'raw', str(image), str(raw)], check=True)
            done = subprocess.run([sys.executable, '-B', str(ROOT / 'image/reproducible.py'),
                                   'name-partitions', str(raw), *commits], capture_output=True, text=True)
            if done.returncode:
                result('partition naming runs', False, done.stderr[-400:])
                return
            raws.append(raw)
        guid, rows = gpt_copies(raws[0])
        names = {kind: name for kind, (_, name) in rows.items()}
        result('both GPT copies carry this project\'s names', names == reproducible.PARTITION_NAMES, str(names))
        result('partition and disk GUIDs derive from the commits',
               rows[reproducible.ROOT_TYPE][0] == uuid.UUID(reproducible.identity(
                   'a' * 40, 'b' * 40, 'partition-waylinux-root')) and
               guid == uuid.UUID(reproducible.identity('a' * 40, 'b' * 40, 'disk-guid')).bytes_le)
        result('naming is deterministic', raws[0].read_bytes() == raws[1].read_bytes())
        result('other commits give other GUIDs', gpt_copies(raws[2])[0] != guid)
        dump = subprocess.run(['sfdisk', '--json', str(raws[0])], capture_output=True, text=True)
        result('sfdisk reads the renamed table without complaint',
               dump.returncode == 0 and 'waylinux-root' in dump.stdout and not dump.stderr.strip(),
               dump.stderr)
        # A disk lacking one of the four partitions is refused, not half renamed.
        broken = folder / 'broken.raw'
        with broken.open('wb') as stream:
            stream.truncate(16 * 1024 * 1024)
        subprocess.run(['sfdisk', '-q', str(broken)], input=b'label: gpt\nstart=2048, size=4096, '
                       b'type=4f68bce3-e8cd-4db1-96e7-fbcaf984b709\n', check=True, stdout=subprocess.DEVNULL)
        before = broken.read_bytes()
        done = subprocess.run([sys.executable, '-B', str(ROOT / 'image/reproducible.py'), 'name-partitions',
                               str(broken), 'a' * 40, 'b' * 40], capture_output=True, text=True)
        result('a disk without the four partitions is refused unchanged',
               done.returncode != 0 and broken.read_bytes() == before, done.stderr[-200:])


def compare_case(work, good, uefi):
    script = ROOT / 'tests/way-reprobuild/packages.py'
    same = subprocess.run([sys.executable, '-B', str(script), str(good), str(good)],
                          capture_output=True, text=True)
    result('two equal package lists compare equal', same.returncode == 0 and 'PASS' in same.stdout,
           same.stdout + same.stderr)
    differ = subprocess.run([sys.executable, '-B', str(script), str(good), str(uefi)],
                            capture_output=True, text=True)
    result('two different package lists are told apart', differ.returncode == 1 and 'differ' in
           differ.stdout + differ.stderr, differ.stdout + differ.stderr)
    files, _ = debian_tree()
    files['var/lib/dpkg/status'] = files['var/lib/dpkg/status'].replace(b'Version: 1.0-0\n', b'Version: 2.0\n')
    version = disk(work, 'version', files, None)
    differ = subprocess.run([sys.executable, '-B', str(script), str(good), str(version)],
                            capture_output=True, text=True)
    result('one version apart is told apart', differ.returncode == 1 and '2.0' in differ.stdout + differ.stderr,
           differ.stdout + differ.stderr)
    files, _, _, _, _, _ = debian_guest_tree(work)
    boot = None
    record = files['etc/way/guest-built']
    files['etc/way/guest-built'] = re.sub(rb'^[0-9a-f]{64}', b'0' * 64, record, count=1, flags=re.M)
    program = debian_disk(work, 'guest-record', files, boot)
    differ = subprocess.run([sys.executable, '-B', str(script), str(good), str(program)],
                            capture_output=True, text=True)
    result('two images whose guest-built programs differ are told apart',
           differ.returncode == 1 and 'guest-built /opt/way-ask/bin/ai: ' in differ.stdout, differ.stdout + differ.stderr)
    files['etc/way/guest-built'] = b'# no program\n'
    program = debian_disk(work, 'guest-record', files, boot)
    differ = subprocess.run([sys.executable, '-B', str(script), str(program), str(program)],
                            capture_output=True, text=True)
    result('an image without a guest-built record fails the comparison',
           differ.returncode == 1 and 'no program recorded in etc/way/guest-built of both images' in differ.stdout,
           differ.stdout + differ.stderr)


def list_case():
    rows = image_check.entries(image_check.PACKAGES / 'preview.list')
    names = [row[0] for row in rows]
    result('preview.list names each package once', len(names) == len(set(names)))
    result('preview.list lines are a name and at most one kind',
           all(re.fullmatch(r'[a-z0-9][a-z0-9+.-]+', row[0]) and
               (len(row) == 1 or (len(row) == 2 and row[1] in image_check.KINDS)) for row in rows))
    refused_rows = image_check.entries(image_check.PACKAGES / 'refused.list')
    result('refused.list lines are name, category, state',
           all(len(row) == 3 and row[2] in ('refused', 'way-brand') for row in refused_rows))
    import fnmatch  # pylint: disable=import-outside-toplevel
    clash = [name for name in names for glob in image_check.refused('refused')
             if fnmatch.fnmatchcase(name, glob)]
    result('no listed package is refused', not clash, str(clash))
    waiting = [name for name in image_check.refused('way-brand') if name not in names]
    result('packages waiting for way-brand are still listed', not waiting, str(waiting))
    metapackages = [name for name in names if name in {row[0] for row in refused_rows
                                                       if row[1] == 'metapackage'}]
    result('no distributor metapackage is listed', not metapackages, str(metapackages))


def exposure_case():
    """The drop-in sets exactly the keys the image walk reads back, within its bounds."""
    import ast  # pylint: disable=import-outside-toplevel
    tree = ast.parse((ROOT / 'tests/way-image/walk.py').read_text())
    table = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                 and getattr(node.targets[0], 'id', '') == 'KERNEL_EXPOSURE')
    values = {}
    for line in (ROOT / 'image/guest/99-way-kernel-exposure.conf').read_text().splitlines():
        key = image_check.sysctl_key(line)
        if key:
            values[key.replace('.', '/')] = int(line.split('=', 1)[1])
    result('the walk reads back every kernel exposure setting', set(values) == set(table),
           f'{sorted(values)} / {sorted(table)}')
    result('the image sets each within the walk\'s bounds',
           all(table[key][0] <= value and (table[key][1] is None or value <= table[key][1])
               for key, value in values.items() if key in table), str(values))
    # 1 locks both (kernel/bpf/syscall.c bpf_unpriv_handler; kernel/kexec_core.c accepts
    # only 1); unprivileged_bpf_disabled 2 refuses too but can be undone, so it is weaker.
    locked = ('kernel/unprivileged_bpf_disabled', 'kernel/kexec_load_disabled')
    result('the walk accepts the locking settings only at the value the image sets',
           all(table.get(key) == (values.get(key), values.get(key)) == (1, 1) for key in locked),
           str({key: (table.get(key), values.get(key)) for key in locked}))


def _normalize_builder_line(line):
    # A guarded variable (${OUT:?}) names the same file.
    return re.sub(r'\$\{(\w+):\?\}', r'$\1', line)


def _builder_indices(text, expected, image, published):
    """Locate the single pinned package check and publish move in a valid builder script."""
    raw_lines = text.splitlines()
    norm_lines = [_normalize_builder_line(line) for line in raw_lines]
    checks = [n for n, line in enumerate(norm_lines) if line == expected]
    moves = [n for n, line in enumerate(norm_lines) if line == f'mv {image} {published}']
    if len(checks) != 1 or len(moves) != 1 or not checks[0] < moves[0]:
        return raw_lines, None, None
    return raw_lines, checks[0], moves[0]


def image_builder_verdict(text, expected, image, published):
    """Require the pinned package check on the new disk before its single publish move."""
    lines = [_normalize_builder_line(line) for line in text.splitlines()]
    calls = [n for n, line in enumerate(lines)
             if 'image/packages/check.py' in line and (image in line or published in line)
             and not line.lstrip().startswith('#')]
    checked = [n for n in calls if lines[n] == expected]
    moved = [n for n, line in enumerate(lines)
             if not line.lstrip().startswith('#') and re.search(r'(?:^|[;&|(])\s*mv\s+', line)
             and (image in line or published in line)]
    reasons = []
    if not calls:
        reasons.append('missing package check')
    elif len(calls) > 1:
        reasons.append('duplicate package check')
    if calls and checked != calls:
        reasons.append('unpinned or unexpected package check')
    if not moved:
        reasons.append('missing publish move')
    elif len(moved) > 1:
        reasons.append('duplicate publish move')
    elif lines[moved[0]] != f'mv {image} {published}':
        reasons.append('unexpected publish move')
    if calls and moved and any(n >= moved[0] for n in calls):
        reasons.append('package check after publish')
    good = (not reasons and len(calls) == 1 and checked == calls and len(moved) == 1
            and lines[moved[0]] == f'mv {image} {published}' and checked[0] < moved[0])
    detail = (f'reasons={reasons}, package calls={calls}, pinned checks={checked}, '
              f'publish moves={moved}')
    return good, detail


def image_builders_case():
    """All three builders check the new disk with pinned Python before publishing it."""
    builders = {
        'image/build.sh': (
            '"$OUT/way-test.new.qcow2"', '"$OUT/way-test.qcow2"',
            'toolroot_python image/packages/check.py --base debian '
            '"$OUT/way-test.new.qcow2" standard "$PAYLOAD/manifest"'),
        'image/secureboot/build-debian.sh': (
            '"$OUT/way-test.new.qcow2"', '"$OUT/way-test.qcow2"',
            'toolroot_python image/packages/check.py --base debian '
            '"$OUT/way-test.new.qcow2" standard "$payload/manifest"'),
        'services/agentic/image.sh': (
            '"$WL_IMAGE_OUT/way-agentic.new.qcow2"', '"$WL_IMAGE_OUT/way-agentic.qcow2"',
            'toolroot_python image/packages/check.py --base debian --agentic '
            '"$WL_IMAGE_OUT/way-agentic.new.qcow2" standard '
            '"$payload/manifest" "$payload/agentic.manifest"'),
    }
    for path, (image, published, expected) in builders.items():
        text = (ROOT / path).read_text()
        raw_lines, check_idx, move_idx = _builder_indices(text, expected, image, published)
        good, detail = image_builder_verdict(text, expected, image, published)
        expected_good = (
            f'reasons=[], package calls={[check_idx]}, pinned checks={[check_idx]}, '
            f'publish moves={[move_idx]}'
        )
        result(f'{path} checks its image with pinned Python before publishing it',
               good and check_idx is not None and detail == expected_good, detail)
        if check_idx is None or move_idx is None:
            result(f'{path} mutation controls require one pinned check before one publish move',
                   False, detail)
            continue

        check_line = raw_lines[check_idx]
        stale_line = check_line.replace('toolroot_python ', 'python3 ', 1)
        published_check_line = _normalize_builder_line(check_line).replace(image, published, 1)
        without_check = raw_lines[:check_idx] + raw_lines[check_idx + 1:]

        mutations = (
            (
                'rejects the old machine Python package check',
                raw_lines[:check_idx] + [stale_line] + raw_lines[check_idx + 1:],
                ['unpinned or unexpected package check'],
                [check_idx], [], [move_idx],
            ),
            (
                'rejects a missing package check',
                without_check,
                ['missing package check'],
                [], [], [move_idx - 1],
            ),
            (
                'rejects a commented-out package check',
                raw_lines[:check_idx] + ['# ' + check_line] + raw_lines[check_idx + 1:],
                ['missing package check'],
                [], [], [move_idx],
            ),
            (
                'rejects a duplicate pinned package check',
                raw_lines[:check_idx + 1] + [check_line] + raw_lines[check_idx + 1:],
                ['duplicate package check'],
                [check_idx, check_idx + 1], [check_idx, check_idx + 1], [move_idx + 1],
            ),
            (
                'rejects an extra machine Python package check beside the pinned check',
                raw_lines[:check_idx] + [stale_line] + raw_lines[check_idx:],
                ['duplicate package check', 'unpinned or unexpected package check'],
                [check_idx, check_idx + 1], [check_idx + 1], [move_idx + 1],
            ),
            (
                'rejects a package check after publishing',
                without_check[:move_idx] + [check_line] + without_check[move_idx:],
                ['package check after publish'],
                [move_idx], [move_idx], [move_idx - 1],
            ),
            (
                'rejects a package check on the published image after publishing',
                without_check[:move_idx] + [published_check_line] + without_check[move_idx:],
                ['unpinned or unexpected package check', 'package check after publish'],
                [move_idx], [], [move_idx - 1],
            ),
        )
        for label, mutated_lines, want_reasons, want_calls, want_checked, want_moved in mutations:
            mutated = '\n'.join(mutated_lines) + '\n'
            verdict_ok, detail = image_builder_verdict(mutated, expected, image, published)
            expected_detail = (
                f'reasons={want_reasons}, package calls={want_calls}, '
                f'pinned checks={want_checked}, publish moves={want_moved}'
            )
            result(f'{path} {label}',
                   mutated != text and not verdict_ok and detail == expected_detail,
                   f'expected {expected_detail}; got ok={verdict_ok}, {detail}')
    agentic = (ROOT / 'services/agentic/image.sh').read_text()
    result('the agentic image is checked with its own manifest too',
           '"$payload/manifest" "$payload/agentic.manifest"' in agentic)


def agreement_case():
    """The three preview units agree on what the Debian image holds (preview stack): the list, the
    kernel unit's pin, the brand check's Debian deny rules, the own packages and the archive entry."""
    pin = (ROOT / 'image/debian/way-boot.pref').read_text()
    pinned = [glob for line in pin.splitlines() if line.startswith('Package: ')
              for glob in line.split()[1:]]
    names = image_check.listed('standard') | image_check.listed('uefi')
    ours = image_check.own()
    import fnmatch  # pylint: disable=import-outside-toplevel
    clash = sorted(name for name in names | ours if any(fnmatch.fnmatchcase(name, g) for g in pinned))
    result('no listed package is one the kernel pin refuses', bool(pinned) and not clash, str(clash))
    spec = importlib.util.spec_from_file_location('preview_kernels', ROOT / 'tools/preview-kernels.py')
    kernels = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kernels)
    foreign = sorted(name for name in names | ours if kernels.KERNEL_PACKAGE.fullmatch(name))
    result('no listed package is one tools/preview-kernels.py calls foreign', not foreign, str(foreign))
    held = [row[0] for row in image_check.entries(image_check.PACKAGES / 'held.list')]
    result('no held glob covers a pinned package',
           not [g for g in held if any(fnmatch.fnmatchcase(p.rstrip('*'), g) or fnmatch.fnmatchcase(g, p)
                                       for p in pinned)], str(held))
    rules = brand_check.PROFILES['debian']['packages'] + brand_check.BOOT_RULES
    kept = brand_check.PROFILES['debian']['kept']
    denied = {name: pattern for name in names for _g, pattern in rules if fnmatch.fnmatchcase(name, pattern)}
    unexcused = sorted(name for name in denied if name not in kept)
    result('every listed package a brand rule denies is an exact exception', not unexcused, str(unexcused))
    lonely = sorted(name for name in denied if name in kept
                    and not set(kept[name][0]) & names)
    result('each exception\'s dependent is listed', not lonely, str(lonely))
    stale = sorted(name for name in kept if name not in names)
    result('no exception outlives its package in the list', not stale, str(stale))
    result('every exception says why it shows nothing',
           all(len(reason) > 20 and users for users, reason in kept.values()))
    result('the brand check enforces every group', set(brand_check.LANDED) == set(brand_check.GROUPS))
    stage = (ROOT / 'image/debian/brand.sh').read_text()
    result('the own packages are the brand step\'s packages, not listed, not refused',
           ours and all(f'{name}.deb' in stage for name in ours) and not ours & names and
           not [n for n in ours for g in image_check.refused('refused') if fnmatch.fnmatchcase(n, g)],
           str(sorted(ours)))
    values = snapshot()
    shipped = debian_packages().sources_text(values)
    entry = brand_check.enabled_sources('/etc/apt/sources.list.d/debian.sources', shipped)
    legacy = brand_check.enabled_sources('/etc/apt/sources.list', image_guest.LEGACY_SOURCES_TEXT)
    result('the archive entry the seal writes passes the brand check\'s archive-source rule',
           not entry and not legacy, f'{entry} {legacy}')
    enabled = shipped.replace('Enabled: no\n', '')
    result('the same entry enabled fails that rule',
           bool(brand_check.enabled_sources('/etc/apt/sources.list.d/debian.sources', enabled)))
    builds = ('image/build.sh', 'image/secureboot/build-debian.sh', 'tools/release/build-test-image.sh',
              'services/agentic/image.sh')
    strict = {path: [line for line in (ROOT / path).read_text().splitlines()
                     if 'image/brand-check.py' in line and not line.lstrip().startswith('#')]
              for path in builds}
    result('every image build runs the strict brand check, once',
           all(len(lines) == 1 and '--builder' not in lines[0] and '--enforce' not in lines[0]
               and '--report' not in lines[0] for lines in strict.values()), str(strict))


def staging_case():
    """image/build.sh puts in the payload's packages/ every file guest.py reads from there (the
    host tests cannot run guest.py; a missing file would fail only in the builder guest). The
    standard image is the Debian base's: its lists are image/packages/debian/'s, staged under
    their own names beside guest.py."""
    guest_text = (ROOT / 'image/packages/guest.py').read_text()
    read = set(re.findall(r"HERE / '([^']+)'", guest_text))
    build = (ROOT / 'image/build.sh').read_text().replace('\\\n', ' ')
    copied = set(re.findall(r'image/packages/(?:debian/)?([A-Za-z0-9_.-]+)', ' '.join(
        line for line in build.splitlines() if line.lstrip().startswith('cp ') and '"$PAYLOAD/packages/"' in line)))
    written = set(re.findall(r'"\$PAYLOAD/packages/([A-Za-z0-9_.-]+)"', build))
    missing = sorted(read - copied - written)
    result('image/build.sh stages every file guest.py reads', bool(read) and not missing,
           f'missing {missing}')
    staged = re.findall(r'image/packages/[A-Za-z0-9_./-]+\.list', ' '.join(
        line for line in build.splitlines() if line.lstrip().startswith('cp ') and '"$PAYLOAD/packages/"' in line))
    sources = {f'image/packages/debian/{p.name}' for p in (ROOT / 'image/packages/debian').iterdir()
               if p.suffix == '.list'}
    result('every list of image/packages/debian is staged, and no other list',
           bool(sources) and set(staged) == sources, str(sorted(set(staged) ^ sources)))


INSTALL = re.compile(
    r'apt-get\s+(-\S+\s+)*(install|update|upgrade|dist-upgrade)'
    r'|(?m:^[ \t]*(?:/usr/bin/)?dpkg(?:[ \t]+--root[ \t]+\S+)?[ \t]+'
    r'(?:-i|--install|--unpack|--configure|--triggers-only)\b)')


def install_lines_outside_fixtures(text):
    """The lines of a host test that install packages and are not inside a quoted argument of a
    payload_case call (its case name and its fixture text, which may span lines)."""
    # Each character's state, as the shell reads it: in a quoted string of a payload_case
    # statement or not (comments, double quotes and backslashes as the shell takes them).
    fixture = bytearray(len(text))
    state, statement, start, index = 'plain', '', True, 0
    while index < len(text):
        char = text[index]
        if state == 'plain':
            if start and not char.isspace():
                statement, start = text[index:].split(None, 1)[0], False
            if char == '#' and (index == 0 or text[index - 1] in ' \t\n;'):
                index = text.find('\n', index)
                index = len(text) if index < 0 else index
                continue
            if char == '\\':
                index += 2
                continue
            if char == "'":
                state = 'single'
            elif char == '"':
                state = 'double'
            elif char in '\n;&|(){}':
                start = True
        elif state == 'single':
            if char == "'":
                state = 'plain'
            elif statement == 'payload_case':
                fixture[index] = 1
        else:
            if char == '\\':
                index += 2
                continue
            if char == '"':
                state = 'plain'
            elif statement == 'payload_case':
                fixture[index] = 1
        index += 1
    lines = {}
    for match in INSTALL.finditer(text):
        if not fixture[match.start()]:
            lines[text.count('\n', 0, match.start()) + 1] = True
    return sorted(lines)


def guest_scripts_case():
    """Every guest script that installs packages takes them from the snapshot."""
    tracked = subprocess.run(['git', '-C', str(ROOT), 'ls-files', 'image', 'tools/instance', 'services',
                              'tests', 'desktop'], capture_output=True, text=True, check=True).stdout.split()
    offenders = []
    for path in tracked:
        if not path.endswith('.sh') or path.startswith('tests/way-packages/'):
            continue
        text = (ROOT / path).read_text(errors='replace')
        if not re.search(r'apt-get\s+(-\S+\s+)*(install|update|upgrade|dist-upgrade)', text):
            continue
        if '.way-apt-snapshot.sh' in text:
            continue
        # Runs from the builder after the snapshot helper, in the same builder guest: a purge and
        # simulations (the default base's also an apt-get update when the snapshot's indexes are
        # not there yet; on the Debian base nothing fetches them again: debian_refresh_case).
        if path == 'image/debian/boot-purge.sh':
            continue
        # A host test (no guest): its package lines are fixture text it feeds the desktop payload's
        # guard (tools/instance/payloads/desktop/apparmor-loads.sh), which must refuse them. Only
        # those lines are exempt: every match there must sit inside a payload_case argument.
        if path == 'tests/way-apparmor/guard_test.sh' and not install_lines_outside_fixtures(text):
            continue
        offenders.append(path)
    result('guest scripts that install packages use the snapshot', not offenders, str(offenders))
    # The host test's exemption covers its fixture lines only: a new install line there fails.
    guard = (ROOT / 'tests/way-apparmor/guard_test.sh').read_text()
    added = guard + "# the payload's install\napt-get install -y extra-package\n"
    quoted = guard + "payload_case 1 \"another's case\" '/^x$/a\\\napt-get install -y other'\n"
    result('the guard test\'s exemption: an install line outside its fixtures fails the rule',
           install_lines_outside_fixtures(added) == [added.count('\n')], str(install_lines_outside_fixtures(added)))
    result('the guard test\'s exemption: an install line in a fixture argument does not',
           install_lines_outside_fixtures(quoted) == [], str(install_lines_outside_fixtures(quoted)))
    joined = 'payload_case 1 "fixture" "/^x$/a\\\napt-get install -y okay" && sh -c "apt-get install -y sneaky"\n'
    result('the guard test\'s exemption ends at a shell separator on the fixture line',
           install_lines_outside_fixtures(joined) == [2], str(install_lines_outside_fixtures(joined)))
    for command in ('dpkg -i /tmp/extra.deb', 'dpkg --root /target -i /tmp/extra.deb',
                    'dpkg --unpack /tmp/extra.deb', 'dpkg --configure -a'):
        outside = guard + command + '\n'
        inside = guard + f'payload_case 1 "package fixture" \'/^x$/a\\\n{command}\'\n'
        result(f'the guard test\'s exemption: {command} is confined to a fixture argument',
               install_lines_outside_fixtures(outside) == [outside.count('\n')]
               and install_lines_outside_fixtures(inside) == [],
               f'{install_lines_outside_fixtures(outside)} / {install_lines_outside_fixtures(inside)}')
    helper = (ROOT / 'tools/instance/run-instance.sh').read_text()
    result('the instance runner hands every guest the snapshot',
           '.way-apt-snapshot.sh' in helper and '.way-archive' in helper)


def payload_pin_case():
    """Find each package transaction of a Debian capable instance payload."""
    root = ROOT / 'tools/instance/payloads'
    command = re.compile(r'^\s*(?:DEBIAN_FRONTEND=\S+\s+)?apt-get\b.*\b'
                         r'(?:install|purge|upgrade|dist-upgrade)\b')
    account = (root / 'desktop/account.sh').read_text()

    def dist_bound(text):
        """The first distribution test must follow an assignment or the account setup."""
        use = re.search(r'\$(?:WAY_DIST\b|\{WAY_DIST\})', text)
        if not use:
            return True
        before = text[:use.start()]
        direct = re.search(r'(?m)^[ \t]*WAY_DIST=debian[ \t]*$', before)
        sourced = re.search(r'(?m)^[ \t]*\. /way/payload/account\.sh[ \t]*$', before)
        return bool(direct or (sourced and re.search(r'(?m)^WAY_DIST=debian$', account)))

    def checked(text):
        lines = text.splitlines()
        transactions, faults = [], []
        for index, line in enumerate(lines):
            if not command.search(line):
                continue
            transactions.append(index + 1)
            prior = [n for n in range(index) if '--recheck ' in lines[n]
                     and not lines[n].lstrip().startswith('#')]
            if not prior:
                faults.append(index + 1)
                continue
            step = prior[-1]
            if (index - step > 10 or
                    not any('if [ "$WAY_DIST" = debian ]' in lines[n]
                            for n in range(max(0, step - 2), step)) or
                    any(re.search(r'\b(?:apt-get|apt-mark|dpkg)\b', lines[n])
                        for n in range(step + 1, index) if not lines[n].lstrip().startswith('#'))):
                faults.append(index + 1)
        return transactions, faults

    found, faults = [], []
    for base_file in sorted(root.glob('*/bases')):
        if 'debian' not in base_file.read_text().split():
            continue
        for script in sorted(base_file.parent.glob('*.sh')):
            text = script.read_text()
            transactions, wrong = checked(text)
            if transactions:
                name = str(script.relative_to(root))
                found.append(name)
                if not dist_bound(text):
                    faults.append(f'{name}: WAY_DIST is unbound before its first use')
                faults.extend(f'{name}:{line}' for line in wrong)
                removed = '\n'.join(line for line in text.splitlines()
                                    if '--recheck ' not in line or line.lstrip().startswith('#'))
                _, control = checked(removed)
                if not control:
                    faults.append(f'{name}: removal control did not fail')
                if name in ('way-ask/run.sh', 'way-prompt-prepare/test.sh'):
                    without_binding = text.replace('WAY_DIST=debian\n', '', 1)
                    if dist_bound(without_binding):
                        faults.append(f'{name}: unbound WAY_DIST control did not fail')
    expected = ['desktop/run.sh', 'way-ask/run.sh', 'way-prompt-prepare/test.sh']
    result('every Debian capable payload package transaction has a preceding pin recheck',
           found == expected and not faults, f'payloads={found}; faults={faults}')


def apparmor_case(work):
    """The package step's AppArmor rule (image/packages/guest.py apparmor_check), on stand-ins: a
    profile folder, a loader that names the directory's profiles, and the kernel's list. Every
    profile shipped and not disabled must be loaded; the lists go into the results."""
    folder = work / 'apparmor'
    profiles, results = folder / 'apparmor.d', folder / 'results'
    (profiles / 'disable').mkdir(parents=True)
    (profiles / 'abstractions').mkdir()
    results.mkdir()
    parser = folder / 'apparmor_parser'
    parser.write_text('#!/bin/sh\n[ "$1" = -N ] && [ -d "$2" ] || exit 2\n'
                      'for file in "$2"/*; do\n'
                      '    [ -f "$file" ] || continue\n'
                      '    case "${file##*/}" in README|*.dpkg-old) continue ;; esac\n'
                      '    [ -e "$2/disable/${file##*/}" ] && continue\n'
                      '    grep -q "^unreadable" "$file" && { echo "AppArmor parser error at line 1" >&2; exit 1; }\n'
                      '    sed -n "s/^profile \\([^ ]*\\) .*/\\1/p" "$file"\n'
                      'done\n')
    parser.chmod(0o755)
    kernel = folder / 'profiles'
    for name, text in (('usr.bin.a', 'profile /usr/bin/a /usr/bin/a {\n}\nprofile helper flags=() {\n}\n'),
                       ('b', 'profile b /usr/bin/b {\n}\n'),
                       ('c', 'profile c /usr/bin/c {\n}\n'),
                       ('namespaced', 'profile :glycin://bwrap /usr/bin/bwrap {\n}\n'),
                       ('c.dpkg-old', 'profile old-c /usr/bin/c {\n}\n'),
                       ('README', 'profile none x {\n}\n'),
                       ('abstractions/base', 'profile abstract x {\n}\n')):
        (profiles / name).write_text(text)
    (profiles / 'disable/c').symlink_to('../c')
    saved = (image_guest.APPARMOR, image_guest.APPARMOR_LOADED, image_guest.APPARMOR_PARSER, image_guest.RESULTS)
    image_guest.APPARMOR, image_guest.APPARMOR_LOADED = profiles, kernel
    image_guest.APPARMOR_PARSER, image_guest.RESULTS = str(parser), results

    def check(loaded):
        kernel.write_text(''.join(f'{name} (enforce)\n' for name in loaded))
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                image_guest.apparmor_check('sync')
        except SystemExit as exit_:
            return f'exit {exit_.code}', out.getvalue()
        return 'pass', out.getvalue()
    try:
        got, text = check(['/usr/bin/a', 'helper', 'b', ':glycin:bwrap', 'unrelated'])
        shipped = (results / 'apparmor-sync-shipped.txt').read_text()
        result('AppArmor rule: every profile shipped and not disabled is loaded',
               got == 'pass' and shipped == '/usr/bin/a\n:glycin:bwrap\nb\nhelper\n'
               and (results / 'apparmor-sync-loaded.txt').is_file(), f'{got} {text} {shipped!r}')
        got, text = check(['/usr/bin/a', 'helper', ':glycin:bwrap'])
        result('AppArmor rule: a profile shipped and not loaded fails, named',
               got == 'exit 1' and 'WAY-PACKAGES FAILED 1 AppArmor profiles shipped and not loaded after sync: b' in text
               and (results / 'apparmor-sync-loaded.txt').read_text() == '/usr/bin/a\n:glycin:bwrap\nhelper\n',
               f'{got} {text}')
        (profiles / 'disable/c').unlink()
        got, text = check(['/usr/bin/a', 'helper', 'b', ':glycin:bwrap'])
        result('AppArmor rule: a profile no longer disabled must be loaded',
               got == 'exit 1' and 'after sync: c' in text, f'{got} {text}')
        (profiles / 'd').write_text('unreadable\n')
        got, text = check(['/usr/bin/a', 'helper', 'b', 'c', ':glycin:bwrap'])
        result('AppArmor rule: a profile file the loader cannot read fails',
               got == 'exit 1' and 'cannot list shipped profiles: AppArmor parser error' in text, f'{got} {text}')
        (profiles / 'd').unlink()
        image_guest.APPARMOR_LOADED = folder / 'no-such-list'
        got, text = check([])
        result('AppArmor rule: no kernel list (AppArmor off) fails',
               got == 'exit 1' and 'AppArmor is not enabled' in text, f'{got} {text}')
    finally:
        image_guest.APPARMOR, image_guest.APPARMOR_LOADED, image_guest.APPARMOR_PARSER, image_guest.RESULTS = saved
    text = (ROOT / 'image/packages/guest.py').read_text()
    sync_body = text[text.index('def sync(extra):'):text.index('\ndef report(')]
    enforce_body = text[text.index("def enforce(step='enforce'):"):text.index('\ndef verify(')]
    seal_body = text[text.index('def seal():'):text.index('\ndef main():')]
    result('AppArmor rule: the package step runs it after its transactions',
           "apparmor_check('sync')" in sync_body and 'apparmor_check(step)' in enforce_body
           and "enforce('seal-enforce')" in seal_body and "apparmor_check('seal')" in seal_body)
    checked = []
    saved_check = image_guest.index_check
    image_guest.index_check = checked.append
    try:
        image_guest.transaction(['apt-get', 'install', 'clean'])
        image_guest.transaction(['apt-get', 'clean'])
    finally:
        image_guest.index_check = saved_check
    result('only the apt-get clean command bypasses the index recheck',
           checked == ['apt-get-install'], repr(checked))


def build_console_case(work):
    """A missing required package-step line refuses each image build mode."""
    spec = importlib.util.spec_from_file_location('build_console', ROOT / 'image/build-console.py')
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    transaction_pin = 'WAY-ARCHIVE recheck apt-get:'
    done = subprocess.run([sys.executable, str(ROOT / 'image/build-console.py'), 'ubuntu', str(work / 'none'),
                           str(work / 'none')], capture_output=True, text=True)
    result('the earlier base\'s console mode is refused (it left the tree)',
           done.returncode != 0 and 'unknown base' in done.stderr, done.stdout + done.stderr)
    for base in ('debian', 'debian-fresh'):
        console, record = work / f'{base}-console', work / f'{base}-rechecks'
        lines = [prefix + ' checked' for modes, prefix, minimum in checker.REQUIRED_LINES
                 if base in modes for _ in range(minimum)]
        checks = [line for line in lines if line.startswith('WAY-ARCHIVE recheck ')]
        console.write_text('\n'.join(lines) + '\n')
        record.write_text('\n'.join(checks) + '\n')

        def run():
            return subprocess.run([sys.executable, str(ROOT / 'image/build-console.py'), base,
                                   str(console), str(record)], capture_output=True, text=True)

        done = run()
        result(f'{base}: required package-step lines pass', done.returncode == 0,
               done.stdout + done.stderr)
        for modes, prefix, minimum in checker.REQUIRED_LINES:
            if base not in modes or minimum == 1:
                continue
            kept = lines.copy()
            kept.remove(prefix + ' checked')
            console.write_text('\n'.join(kept) + '\n')
            record.write_text('\n'.join(line for line in kept
                                        if line.startswith('WAY-ARCHIVE recheck ')) + '\n')
            done = run()
            result(f'{base}: fewer than {minimum} {prefix} lines stops the image build',
                   done.returncode != 0 and prefix in done.stderr,
                   done.stdout + done.stderr)
        for separator in ('\r', '\x0c'):
            malformed = lines.copy()
            malformed[0] = 'PREFIX' + separator + malformed[0]
            console.write_text('\n'.join(malformed) + '\n')
            record.write_text('\n'.join(checks) + '\n')
            done = run()
            result(f'{base}: {separator!r} cannot start a console proof line',
                   done.returncode != 0 and lines[0].split(' checked')[0] in done.stderr,
                   done.stdout + done.stderr)
            malformed_record = checks.copy()
            malformed_record[0] = 'PREFIX' + separator + malformed_record[0]
            console.write_text('\n'.join(lines) + '\n')
            record.write_text('\n'.join(malformed_record) + '\n')
            done = run()
            result(f'{base}: {separator!r} cannot start a recheck record line',
                   done.returncode != 0 and 'invalid Debian recheck record line' in done.stderr,
                   done.stdout + done.stderr)
        if base != 'debian-fresh':
            console.write_text('\n'.join(line for line in lines if 'apparmor sync:' not in line) + '\n')
            done = run()
            result(f'{base}: a missing AppArmor sync line stops the image build',
                   done.returncode != 0 and 'WAY-PACKAGES apparmor sync:' in done.stderr,
                   done.stdout + done.stderr)
        if base == 'debian':
            console.write_text('\n'.join(line for line in lines if 'recheck seal:' not in line) + '\n')
            done = run()
            result('Debian: a recheck record line missing from the console stops the image build',
                   done.returncode != 0 and 'WAY-ARCHIVE recheck seal:' in done.stderr,
                   done.stdout + done.stderr)
            kept = [line for line in lines if not line.startswith(transaction_pin)]
            console.write_text('\n'.join(kept) + '\n')
            record.write_text('\n'.join(line for line in kept
                                        if line.startswith('WAY-ARCHIVE recheck ')) + '\n')
            done = run()
            result('Debian: a missing package-transaction pin line stops the image build',
                   done.returncode != 0 and transaction_pin in done.stderr,
                   done.stdout + done.stderr)
        if base == 'debian-fresh':
            kept = [line for line in lines if not line.startswith(transaction_pin)]
            console.write_text('\n'.join(kept) + '\n')
            record.write_text('\n'.join(line for line in kept
                                        if line.startswith('WAY-ARCHIVE recheck ')) + '\n')
            done = run()
            result('Debian fresh root: a missing package-transaction pin line stops the image build',
                   done.returncode != 0 and transaction_pin in done.stderr,
                   done.stdout + done.stderr)
            for prefix in ('WAY-ARCHIVE recheck builder-tools:', 'WAY-ARCHIVE recheck brand-build:',
                           'WAY-ARCHIVE recheck bootstrap:', 'WAY-ARCHIVE recheck brand-install:',
                           'WAY-ARCHIVE recheck enforce:', 'WAY-ARCHIVE recheck seal:',
                           'WAY-PACKAGES apparmor enforce:'):
                kept = [line for line in lines if not line.startswith(prefix)]
                console.write_text('\n'.join(kept) + '\n')
                record.write_text('\n'.join(line for line in kept
                                            if line.startswith('WAY-ARCHIVE recheck ')) + '\n')
                done = run()
                result(f'Debian fresh root: missing {prefix} stops the image build',
                       done.returncode != 0 and prefix in done.stderr,
                       done.stdout + done.stderr)

    # The Secure Boot image on the fresh root is a branded image too: its mode requires the brand
    # step's two rechecks as debian-fresh does (and passes with its whole list).
    base = 'debian-secureboot'
    console, record = work / f'{base}-console', work / f'{base}-rechecks'
    lines = [prefix + ' checked' for modes, prefix, minimum in checker.REQUIRED_LINES
             if base in modes for _ in range(minimum)]

    def secureboot(kept):
        console.write_text('\n'.join(kept) + '\n')
        record.write_text('\n'.join(line for line in kept if line.startswith('WAY-ARCHIVE recheck ')) + '\n')
        return subprocess.run([sys.executable, str(ROOT / 'image/build-console.py'), base,
                               str(console), str(record)], capture_output=True, text=True)
    done = secureboot(lines)
    result(f'{base}: required package-step lines pass', done.returncode == 0, done.stdout + done.stderr)
    for prefix in ('WAY-ARCHIVE recheck brand-build:', 'WAY-ARCHIVE recheck brand-install:'):
        done = secureboot([line for line in lines if not line.startswith(prefix)])
        result(f'Debian Secure Boot image: missing {prefix} stops the image build',
               done.returncode != 0 and prefix in done.stderr, done.stdout + done.stderr)

def agentic_fresh_cases(work):
    """The agentic image on the Debian fresh-root builder: its console mode requires the fresh
    root's lines and its own; the builder's agentic step does nothing without the payload's
    agentic/ folder (the standard image), refuses a record without the two programs, and otherwise
    runs the package's own script inside the target root; the Debian path stages for that step
    and never patches the builder's test.sh."""
    spec = importlib.util.spec_from_file_location('build_console', ROOT / 'image/build-console.py')
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    console, record = work / 'agentic-console', work / 'agentic-rechecks'
    fresh = [prefix + ' checked' for prefix, minimum in checker.required('debian-fresh') for _ in range(minimum)]
    lines = [prefix + ' checked' for prefix, minimum in checker.required('debian-agentic') for _ in range(minimum)]

    def run(kept, base='debian-agentic'):
        console.write_text('\n'.join(kept) + '\n')
        record.write_text('\n'.join(line for line in kept if line.startswith('WAY-ARCHIVE recheck ')) + '\n')
        return subprocess.run([sys.executable, str(ROOT / 'image/build-console.py'), base,
                               str(console), str(record)], capture_output=True, text=True)

    done = run(lines)
    result('debian-agentic: the fresh root\'s lines and the agentic package\'s pass',
           done.returncode == 0 and set(fresh) < set(lines), done.stdout + done.stderr)
    for prefix in ('WAY-AGENTIC programs built in the guest:', 'WAY-AGENTIC image package installed',
                   'WAY-ARCHIVE recheck bootstrap:', 'WAY-PACKAGES apparmor seal:'):
        done = run([line for line in lines if not line.startswith(prefix)])
        result(f'debian-agentic: missing {prefix} stops the agentic image build',
               done.returncode != 0 and prefix in done.stderr, done.stdout + done.stderr)
    done = run(fresh)
    result('debian-agentic: a standard fresh-root console is not an agentic image\'s',
           done.returncode != 0 and 'WAY-AGENTIC' in done.stderr, done.stdout + done.stderr)
    # The builder's agentic step, as image/debian/builder.sh defines it, with its helpers stubbed.
    builder = (ROOT / 'image/debian/builder.sh').read_text()
    step = re.search(r'^agentic\(\) \{\n.*?^\}\n', builder, re.M | re.S)
    verify = re.search(r'^agentic_verify\(\) \{\n.*?^\}\n', builder, re.M | re.S)
    sequence = [line for line in builder.splitlines() if re.fullmatch(r'[a-z_]+', line)]
    result('the builder runs its agentic step after the root\'s configuration, before its kernel and finish',
           step is not None and verify is not None and sequence.count('agentic') == 1 and
           sequence.index('root_configure') < sequence.index('agentic') < sequence.index('root_kernel')
           < sequence.index('root_finish'), repr(sequence))
    if step is None or verify is None:
        return
    drain = '/usr/lib/way-agentic/console-drain'
    agent = '/usr/lib/way-agentic/way-agentic'
    members = sorted(image_check.agentic_members())

    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def hook(name, staged, recorded, change=None):
        """The step in a payload as services/agentic/image.sh stages it on Debian (every member,
        agentic.manifest of every staged file, both in the manifest); change() alters it after."""
        folder = work / f'agentic-hook-{name}'
        payload = folder / 'payload'
        payload.mkdir(parents=True)
        (folder / 'target/etc/way').mkdir(parents=True)
        if staged:
            for member in members:
                (payload / 'agentic' / member).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / 'services/agentic' / member, payload / 'agentic' / member)
            (payload / 'agentic.manifest').write_text(''.join(
                f'{digest(payload / "agentic" / member)}  agentic/{member}\n' for member in members))
            (payload / 'manifest').write_text(
                f'format=1\n{digest(payload / "agentic.manifest")}  agentic.manifest\n'
                f'{digest(payload / "agentic/install-guest.sh")}  agentic/install-guest.sh\n')
            if change:
                change(payload)
        (folder / 'target/etc/way/guest-built').write_text(
            ''.join(f'{"0" * 64}  {path}\n' for path in recorded))
        script = ('set -eu\nfail() { echo "WAY-IMAGE FAILED $*"; exit 1; }\n'
                  'in_root() { echo "in_root $*"; }\n' f'TARGET={folder}/target\n'
                  + verify.group(0) + step.group(0) + 'agentic\necho step-done\n')
        return subprocess.run(['sh', '-c', script], cwd=payload, capture_output=True, text=True)

    done = hook('standard', False, [])
    result('the builder\'s agentic step is inert for the standard image (no agentic/ staged)',
           done.returncode == 0 and done.stdout == 'step-done\n', done.stdout + done.stderr)
    done = hook('lacking', True, [agent])
    result('the builder\'s agentic step refuses a guest build without the console drain',
           done.returncode == 1 and f'the agentic program {drain} is not in the guest build' in done.stdout
           and 'in_root' not in done.stdout, done.stdout + done.stderr)
    done = hook('agentic', True, [agent, drain])
    lines = done.stdout.splitlines()
    result('the builder\'s agentic step verifies the payload, then installs the package inside the target root',
           done.returncode == 0 and len(lines) == 4 and
           lines[0] == f'WAY-AGENTIC payload verified: {len(members)} files of agentic/ by agentic.manifest; it and the installer by the manifest'
           and lines[1:] == ['WAY-AGENTIC programs built in the guest: way-agentic console-drain',
                             'in_root sh ./agentic/install-guest.sh --image', 'step-done'],
           done.stdout + done.stderr)
    refusals = (
        ('installer', lambda payload: (payload / 'agentic/install-guest.sh').open('a').write('cp /way/payload/x /usr/bin/x\n'),
         'agentic/install-guest.sh differs from its digest in the payload\'s manifest'),
        ('rules', lambda payload: (payload / 'agentic/50-way-agentic.rules').write_text('// changed\n'),
         'agentic/50-way-agentic.rules differs from its digest in agentic.manifest'),
        ('unlisted', lambda payload: (payload / 'agentic/examples/new.run').write_text('#!/bin/sh\n'),
         'agentic/examples/new.run has no entry in agentic.manifest'),
        ('twice', lambda payload: (payload / 'manifest').write_text(
            (payload / 'manifest').read_text() + (payload / 'manifest').read_text().splitlines()[1] + '\n'),
         'agentic.manifest is not in the payload\'s manifest exactly once as a whole entry'),
        ('entry-twice', lambda payload: (payload / 'agentic.manifest').open('a').write(
            (payload / 'agentic.manifest').read_text().splitlines()[0] + '\n'),
         'agentic.manifest differs from its digest in the payload\'s manifest'),
        ('program', lambda payload: (payload / 'agentic/way-agentic').write_bytes(b'#!/bin/sh\n'),
         'agentic/way-agentic has no entry in agentic.manifest'),
        ('spaced-name', lambda payload: (payload / 'manifest').write_text(re.sub(
            r'(  agentic/install-guest\.sh)$', r'\1 extra', (payload / 'manifest').read_text(), flags=re.M)),
         'agentic/install-guest.sh is not in the payload\'s manifest exactly once as a whole entry'),
        ('malformed-beside', lambda payload: (payload / 'manifest').open('a').write(
            '0' * 63 + '  agentic/install-guest.sh\n'),
         'agentic/install-guest.sh is not in the payload\'s manifest exactly once as a whole entry'),
    )
    for name, change, message in refusals:
        done = hook(name, True, [agent, drain], change)
        result(f'the builder\'s agentic step refuses a changed payload before the installer runs ({name})',
               done.returncode == 1 and message in done.stdout and 'in_root' not in done.stdout,
               done.stdout + done.stderr)

    def relisted(payload):
        """A second entry for one file inside agentic.manifest, with the manifest's digest of it
        made again, so that only the duplicate is wrong."""
        listing = payload / 'agentic.manifest'
        listing.write_text(listing.read_text() + listing.read_text().splitlines()[0] + '\n')
        manifest = payload / 'manifest'
        manifest.write_text(re.sub(r'^[0-9a-f]{64}  agentic\.manifest$', f'{digest(listing)}  agentic.manifest',
                                   manifest.read_text(), flags=re.M))
    done = hook('relisted', True, [agent, drain], relisted)
    result('the builder\'s agentic step refuses a file listed twice in agentic.manifest',
           done.returncode == 1 and f'agentic/{members[0]} is in agentic.manifest more than once' in done.stdout
           and 'in_root' not in done.stdout, done.stdout + done.stderr)
    # The installer installs from the staged folder only (so every input is a file agentic_verify
    # judged): each source of its install commands is "$base/...".
    install = (ROOT / 'services/agentic/install-guest.sh').read_text()
    sources = [word for line in install.splitlines() if re.match(r'\s*(\[.*\] \|\| )?install ', line)
               and ' -d ' not in line for word in line.split('install ', 1)[1].split()[:-1]
               if not word.startswith('-') and word not in ('644', '755', '700')]
    result('the agentic installer installs files from its staged folder only (or the verified manifest)',
           sources and all(word.startswith('"$base/') or word == '/way/payload/agentic.manifest'
                           or (word == '"$unit"' and 'for unit in "$base"/*.service; do' in install)
                           for word in sources),
           repr(sources))
    # Each drop-in the image check expects (check.py AGENTIC_DROPINS) is what the installer's
    # printf line writes.
    printed = {target: data.encode().decode('unicode_escape').encode() for data, target in
               re.findall(r"^\s*printf '([^']*)' > /(\S+)$", install, re.M)}
    result('the image check\'s agentic drop-ins are the installer\'s own',
           printed == image_check.AGENTIC_DROPINS, repr(printed))
    agentic_commit_cases(work)
    image_steps = install.split('[ "${1:-}" = --image ] || exit 0\n', 1)
    result('the package\'s --image steps install the agentic manifest and say so',
           len(image_steps) == 2 and 'install -m 644 /way/payload/agentic.manifest /etc/way/agentic-manifest' in image_steps[1]
           and "echo 'WAY-AGENTIC image package installed'" in image_steps[1], install[-400:])
    # services/agentic/image.sh (the Debian base's alone): no line writes the builder's test.sh; it
    # runs the fresh root and its console mode.
    debian_text = (ROOT / 'services/agentic/image.sh').read_text()
    outside = [line for line in debian_text.splitlines() if '$payload/test.sh' in line or
               re.match(r'if \[ "\$DIST" = ', line)]
    result('the agentic image\'s Debian path leaves the builder\'s test.sh as the standard image staged it',
           not outside and 'WL_INSTANCE_TARGET="$name"' in debian_text
           and 'build-console.py debian-agentic' in debian_text and 'guest-disk' in debian_text, repr(outside))



def agentic_commit_cases(work):
    """The agentic package's text is anchored to the commit the manifest names: staged from the
    commit's bytes (services/agentic/image.sh on Debian) whatever the working tree holds, and on
    the built disk compared with those bytes (image/packages/check.py agentic_text, rule A1)."""
    source = (ROOT / 'services/agentic/image.sh').read_text()
    block = re.search(r'^staged_commit=\$\(.*?^done\n', source, re.M | re.S)
    result('services/agentic/image.sh stages the agentic files from the commit on Debian', block is not None)
    if block is None:
        return
    repo = work / 'agentic-commit-repo'
    (repo / 'services/agentic').mkdir(parents=True)
    rule = repo / 'services/agentic/50-way-agentic.rules'
    rule.write_text('// the committed rule\n')
    git = ['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
    subprocess.run(git[:3] + ['init', '-q'], check=True)
    subprocess.run(git + ['add', '.'], check=True)
    subprocess.run(git + ['commit', '-q', '-m', 'c'], check=True)
    commit = subprocess.run(git[:3] + ['rev-parse', 'HEAD'], capture_output=True, text=True, check=True).stdout.strip()
    rule.write_text('// an edited rule in the working tree\n')

    def stage(name, members):
        payload = work / f'agentic-commit-{name}'
        (payload / 'agentic').mkdir(parents=True)
        (payload / 'manifest').write_text(f'format=1\nouter_commit={commit}\n')
        script = f'set -eu\npayload={payload}\nmembers=$(printf "%s\\n" {" ".join(members)})\n' + block.group(0)
        done = subprocess.run(['sh', '-c', script], cwd=repo, capture_output=True, text=True)
        return done, payload

    done, payload = stage('edited', ['50-way-agentic.rules'])
    result('a working tree with an edited agentic rule stages the commit\'s bytes, not the edit',
           done.returncode == 0 and (payload / 'agentic/50-way-agentic.rules').read_text() == '// the committed rule\n',
           done.stdout + done.stderr)
    done, _ = stage('absent', ['50-way-agentic.rules', 'way-action'])
    result('a staged name the commit does not hold is refused',
           done.returncode != 0 and 'services/agentic/way-action is not a file of the commit' in done.stderr,
           done.stdout + done.stderr)
    # The built disk: a stand-in for the root's file table, judged by Judge.agentic_text.
    head = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                          check=True).stdout.strip()
    manifest = work / 'agentic-commit-manifest'
    manifest.write_text(f'format=1\nouter_commit={head}\n')
    expected = image_check.agentic_expected(head)
    programs = {'usr/lib/way-agentic/way-agentic': b'\x7fELF', 'usr/lib/way-agentic/console-drain': b'\x7fELF'}

    class Root:
        def __init__(self, files):
            self.files = files

        def read(self, path, limit=None):
            return self.files[path]

    def judged(files):
        judge = image_check.Judge('standard', [manifest], agentic=True)
        count = judge.agentic_text(Root(files))
        return count, judge.failures

    count, failures = judged({**expected, **programs})
    result('the agentic package\'s installed text as the commit holds it passes',
           not failures and count == len(expected) and 'etc/polkit-1/rules.d/50-way-agentic.rules' in expected,
           repr(failures[:3]))
    rule_path = 'etc/polkit-1/rules.d/50-way-agentic.rules'
    count, failures = judged({**expected, **programs, rule_path: b'polkit.addRule(function () { return "yes"; });\n'})
    result('an installed agentic rule that differs from the commit\'s is refused',
           any(f'/{rule_path}: differs from the commit' in failure for failure in failures), repr(failures[:3]))
    count, failures = judged({**expected, **programs, 'etc/way-agentic/extra.run': b'#!/bin/sh\n'})
    result('an extra file in a folder of the agentic package is refused',
           any('/etc/way-agentic/extra.run: a file in a folder of the agentic package' in failure for failure in failures),
           repr(failures[:3]))
    changed = dict(expected)
    changed[image_check.AGENTIC_RECORD] = expected[image_check.AGENTIC_RECORD] + b'0' * 64 + b'  agentic/extra\n'
    count, failures = judged({**changed, **programs})
    result('an agentic manifest in the image other than the committed list is refused',
           any(f'/{image_check.AGENTIC_RECORD}: differs from the commit' in failure for failure in failures),
           repr(failures[:3]))
    judge = image_check.Judge('standard', [manifest])
    result('the image check judges no agentic text on an image it is not told is the agentic one',
           judge.agentic_text(Root({**expected, **programs})) == 0 and not judge.failures, repr(judge.failures[:3]))


REFRESH = re.compile(r'apt-get\s+(-\S+\s+)*update|\bapt\s+(-\S+\s+)*update|apt-helper\s+(-\S+\s+)*download|apt\.systemd\.daily')


def debian_refresh_case():
    """No guest step or helper of the Debian image's build fetches the package indexes again after
    the package-source step has proved them (a step that finds them missing fails): the files
    image/build.sh stages for that base (its boot purge over the default base's)."""
    staged = sorted(path for folder in ('image/debian', 'image/guest') for path in (ROOT / folder).iterdir()
                    if path.is_file())
    staged += [ROOT / 'image/packages/guest.py', ROOT / 'image/packages/debian/debian.py']
    found = [f'{path.relative_to(ROOT)}: {match[0]}' for path in staged
             for match in REFRESH.finditer(path.read_text(errors='replace'))]
    result('the Debian build fetches no index after the proof', not found, str(found[:3]))
    # The rule itself: it finds the refresh the Debian boot purge once had.
    result('the refresh rule finds an index refresh',
           bool(REFRESH.search('    apt-get update > "$results/boot-purge-apt-update.log" 2>&1')))
    # The boot purge's transactions are each checked independently against the proven indexes.
    purge = (ROOT / 'image/debian/boot-purge.sh').read_text()
    commands = []
    lines = purge.splitlines()
    for index, line in enumerate(lines):
        if re.match(r'^\s*(?:if )?apt-get\s', line):
            before = lines[index - 1].strip() if index else ''
            commands.append((line.strip(), before))
    result('every Debian boot-purge APT transaction has its own index recheck',
           len(commands) == 4 and all(before.startswith('recheck ') for _, before in commands),
           str(commands))


def main():
    if not SCRATCH.is_relative_to((ROOT / 'local/tmp').resolve()):
        raise SystemExit('TMPDIR must stay under local/tmp')
    SCRATCH.mkdir(parents=True, exist_ok=True)
    os.environ['TMPDIR'] = str(SCRATCH)
    result('package checker defaults to Debian',
           image_check.BASE == 'debian' and image_check.PACKAGES == ROOT / 'image/packages/debian')
    list_case()
    exposure_case()
    guest_scripts_case()
    payload_pin_case()
    debian_refresh_case()
    image_builders_case()
    agreement_case()
    staging_case()
    image_check.PACKAGES = ROOT / 'image/packages/debian'
    with tempfile.TemporaryDirectory(prefix='selftest-', dir=SCRATCH) as name:
        work = Path(name)
        good, uefi = check_cases(work)
        debian_cases(work)
        apparmor_case(work)
        build_console_case(work)
        agentic_fresh_cases(work)
        guest_build_cases(work)
        payload_cases(work)
        list_folder_cases(work)
        naming_case(work)
        compare_case(work, good, uefi)
    print('way-packages selftest: ' + ('PASS' if not FAILED else f'FAIL ({len(FAILED)}: {", ".join(FAILED)})'))
    sys.exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()
