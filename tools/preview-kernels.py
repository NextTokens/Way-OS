#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Refuse a built preview image that can boot any kernel but this project's.

Owner decision 9: the replaceable VM preview carries this project's kernels only. This
check reads the BUILT image (a standalone qcow2 under local/), never the builder's word,
through the bounded readers the release audit uses (tests/way-reprobuild/check.py,
tools/release/ext4.py): nothing is mounted and no name from the image becomes a host path.

It refuses, on every partition of the disk:
  - a Linux kernel (by content: a bzImage setup header, a PE file with a .linux section)
    other than /boot/vmlinuz-<release> of a boot area, and that one when its embedded
    version is not <release> (or, with --kernel, its bytes are not the checked kernel's);
  - a unified kernel image other than the two slots /EFI/Linux/way.efi and way-previous.efi
    of the EFI partition naming <release> (with --kernel, .linux byte for byte the checked
    kernel), and either slot missing; none at all for --kind grub;
  - on the EFI partition, anything but this project's chain (--kind uki: systemd-boot at
    the removable path, the two UKI slots, its loader.conf; --kind grub: nothing that runs),
    and a shim (a PE file with an embedded vendor certificate) anywhere;
  - a PE file it cannot read as a signed program (its layout or a signature does not parse),
    anywhere: what it cannot read it does not clear;
  - an EFI program a distribution signed for Secure Boot, anywhere (the EFI partition, a boot
    area, a package's files in the root): by its signature, when a certificate in it is one of
    the distributors' signing certificates or authorities of tools/distributor-signers.txt (by
    key identifier, its own or its issuer's), and by its name (a PE file named *.efi.signed or
    *.efi.stub.signed: the files of the distributions' signed loader packages);
  - a kernel, initrd, System.map, config, vmlinux or memtest file by name in a boot area
    for anything but <release>, and a /boot link that does not lead to one of ours;
  - a module tree (/usr/lib/modules/*, /lib/modules/*) other than <release>, and a kernel
    module (by content) outside that tree;
  - initramfs-tools state, or an APT archive, of another kernel;
  - a GRUB loader command (linux, initrd, chainloader, multiboot, ...) that names any file
    but ours, or that the check cannot read without running GRUB's script (eval, another
    loader's configuration); a command that reads another GRUB script (source, configfile,
    normal) unless that script is a .cfg the check reads itself; a script that points the
    folder GRUB reads further scripts from ($prefix, $config_directory) anywhere but a grub
    folder the check reads;
  - on a --kind uki image, a missing loader/loader.conf;
  - an installed or remembered distribution kernel or distributor Secure Boot loader package
    in the dpkg database, by its name or by its source package (a -signed source: the build
    of a distribution's code-signing service);
  - a missing or altered APT pin (image/guest/way-boot.pref) that keeps them out of the
    guest's installs and upgrades.
A boot area is /boot of a filesystem that has /etc and /usr, or the whole of any other
ext4 filesystem (the separate boot partition). Exit 0 PASS, 1 FAIL, 2 error.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
sys.path.append(str(Path(__file__).resolve().parents[1] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools/release'))
import ext4  # noqa: E402
# tools/release/signatures.py reads zstd with compression.zstd (Python 3.14); on Debian 13's Python
# 3.13 the shared stand-in (tools/py313) is put on the path, only then.
try:
    import compression.zstd  # noqa: F401
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools/py313'))
import signatures  # noqa: E402
from cryptography import x509  # noqa: E402

PIN = ROOT / 'image/guest/way-boot.pref'
# The pins this check accepts with --pin: the default base's and the Debian base's.
PINS = (PIN, ROOT / 'image/debian/way-boot.pref')
PIN_PATH = ('etc', 'apt', 'preferences.d', 'way-boot.pref')
# Distribution kernel packages, their modules, headers (they make a module tree of their own)
# and meta packages, and the distributor's Secure Boot loaders: guest/boot-purge.sh's set.
KERNEL_PACKAGE = re.compile(
    r'linux-(image|modules|main-modules|signed|unsigned|objects|buildinfo|headers)-.+|'
    r'linux-(generic|virtual|kvm|lowlatency|oem|hwe)([-.].*)?|'
    r'shim|shim-signed|shim-unsigned|grub-efi-amd64-signed|grub-efi-amd64|fwupd-signed|secureboot-db|'
    # The Debian base's names of the same (image/debian/boot-purge.sh): its kernel build helpers
    # and its Secure Boot loaders and their signed helpers.
    r'linux-kbuild-.+|shim-signed-common|shim-helpers-amd64-signed|fwupd-amd64-signed|'
    # Any package named -signed (the output of a distribution's code-signing service: Debian's
    # systemd-boot-efi-amd64-signed among them), and the installer's netboot images, each with a
    # distribution kernel (tools/instance/payloads/boot-packages derives the set).
    r'[a-z0-9][a-z0-9.+-]*-signed|debian-installer-.+-netboot-.+|'
    # A package the derivation could not examine to its end is denied as a boot package is.
    r'golang-1\.24-src|ipxe')
# The signers of the distributions' Secure Boot programs, by key identifier: derived from the
# pinned archive (tools/instance/payloads/boot-packages) and held to its recorded answer.
SIGNERS = ROOT / 'tools/distributor-signers.txt'
# The files of a distribution's signed loader packages, by name (Debian's and Ubuntu's alike).
SIGNED_NAME = re.compile(r'.+\.efi(\.stub)?\.signed', re.I)
# A kernel's companions by name in a boot area. Ours are <prefix><release> exactly.
OURS_PREFIX = ('vmlinuz-', 'initrd.img-', 'System.map-', 'config-')
KERNEL_NAMES = re.compile(r'(vmlinuz|vmlinux|bzImage|initrd|initramfs|System\.map|config-|abi-|'
                          r'retpoline-|memtest|kernel-|linux)', re.I)
INITRD_NAME = re.compile(r'initrd\.img-.+|initramfs-.+\.img|initrd-.+\.img')
# GRUB commands that start, or hand a file to, something that runs: each must name ours.
LOADERS = {'linux', 'linux16', 'linuxefi', 'initrd', 'initrd16', 'initrdefi', 'chainloader',
           'multiboot', 'multiboot2', 'module', 'module2', 'kfreebsd', 'knetbsd', 'kopenbsd',
           'legacy_kernel', 'legacy_initrd', 'xnu_kernel', 'xnu_kernel64', 'ntldr', 'freedos',
           'truecrypt', 'plan9', 'appleloader', 'pxechainloader', 'bsd', 'netbsd',
           'legacy_initrd_nounzip'}
# Commands that run text the check would have to evaluate as GRUB does, or a configuration in
# another loader's language.
OPAQUE = {'eval', 'extract_entries_source', 'extract_entries_configfile',
          'extract_legacy_entries_source', 'extract_legacy_entries_configfile',
          'extract_syslinux_entries_source', 'extract_syslinux_entries_configfile', 'blscfg',
          'syslinux_source', 'syslinux_configfile', 'legacy_source', 'legacy_configfile'}
# Commands that read another GRUB script. Its file must be one the check reads itself: a .cfg
# under a grub folder of a boot area (or the root's /grub), named literally, in a folder named
# literally or as GRUB's own $prefix / $config_directory.
SCRIPT_READERS = {'source', 'configfile', 'normal'}
SCRIPT_FOLDERS = {'$prefix', '${prefix}', '$config_directory', '${config_directory}'}
# The variables those folders come from: the check does not follow a script that sets them.
FOLDER_VARIABLES = {'prefix', 'config_directory'}
GRUB_KEYWORDS = {'if', 'then', 'elif', 'else', 'fi', 'for', 'do', 'done', 'while', 'until', '!'}
CHUNK = 65536
REMOVABLE = ('efi', 'boot', 'bootx64.efi')
UKI_SLOTS = {('efi', 'linux', 'way.efi'), ('efi', 'linux', 'way-previous.efi')}
LOADER_CONF = ('loader', 'loader.conf')
LOADER_KEYS = {'default', 'timeout', 'editor', 'auto-entries', 'auto-firmware', 'console-mode'}


def load_signers(path=SIGNERS):
    """{key identifier: subject} of a file of `<key id> <certificate SHA-256> <subject>` lines."""
    signers = {}
    for line in Path(path).read_text().splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        key, digest, subject = line.split(None, 2)
        if not re.fullmatch(r'[0-9a-f]{40}([0-9a-f]{24})?', key) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError(f'invalid line in {Path(path).name}: {line}')
        signers[bytes.fromhex(key)] = subject
    if not signers:
        raise ValueError(f'{Path(path).name} names no signer')
    return signers


def sections(data):
    """A PE file's sections, by the release tools' reader in the same unsigned mode the signature
    check uses (signatures.Layout, require_directory=False): parsed whole, and read for a file
    without a certificate directory too. Every decision of this check that depends on a program's
    sections reads them here (program, uki, removable); the release audit keeps the strict form."""
    return signatures.Layout(data, require_directory=False).sections


def distributor_signer(data, signers):
    """(who, None) when a PE file's signatures carry one of `signers` (a certificate whose own or
    whose issuer's key identifier is listed, or a signer named by a listed key identifier);
    (None, None) when they carry none; (None, why) when the file or a signature on it cannot be
    read. The file is parsed whole by the release tools' reader (signatures.Layout, the one the
    boot-packages derivation uses too): a file without a certificate directory has no signature
    only once it parsed whole; what the reader cannot parse is no program the check can clear.
    The signatures are read, not verified: the firmware and the release audit verify; this
    names."""
    try:
        layout = signatures.Layout(data, require_directory=False)
        blobs = list(layout.blobs(data))
    except (ValueError, IndexError, struct.error) as error:
        return None, f'its PE layout: {error}'
    for number, blob in enumerate(blobs, 1):
        try:
            signed = signatures.SignedData(blob)
            for signer in signed.signers:
                if signer.key_id in signers:
                    return f'a signer with the key of {signers[signer.key_id]}', None
            for certificate in signed.certificates:
                ids = {signatures.key_id(certificate)}
                try:
                    ids.add(certificate.extensions.get_extension_for_class(
                        x509.AuthorityKeyIdentifier).value.key_identifier)
                except x509.ExtensionNotFound:
                    pass
                for key in ids & signers.keys():
                    return f'{certificate.subject.rfc4514_string()}, key of {signers[key]}', None
        except (ValueError, IndexError, struct.error) as error:
            return None, f'its signature {number}: {error}'
    return None, None


def bounded():
    spec = importlib.util.spec_from_file_location('way_reprobuild_check',
                                                  ROOT / 'tests/way-reprobuild/check.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def kernel_version(data):
    """The version a bzImage's setup header names, or None if the bytes are no bzImage."""
    if len(data) < 0x210 or data[0x202:0x206] != b'HdrS' or data[0x1fe:0x200] != b'\x55\xaa':
        return None
    pointer = int.from_bytes(data[0x20e:0x210], 'little')
    start = 0x200 + pointer
    if not pointer or start >= len(data):
        return ''
    return data[start:data.find(b'\0', start, start + 256)].decode('ascii', 'replace')


def grub_commands(text):
    """(line number, words) for each command of a GRUB script, as GRUB splits them: at ';',
    '{', '}' and a line's end outside quotes, comments dropped, quotes removed (a '$' is kept
    in the word), and the keywords before a command (if, then, else, do, ...) stripped, so
    that `if true; then linux /x; fi` yields `true` and `linux /x`. A ${name} stays one word."""
    for number, line in enumerate(text.splitlines(), 1):
        commands, words, word, quote, quoted, index = [], [], '', None, False, 0
        while index < len(line):
            char = line[index]
            if quote:
                if char == quote:
                    quote = None
                elif char == '\\' and quote == '"' and index + 1 < len(line):
                    index += 1
                    word += line[index]
                else:
                    word += char
            elif char in '\'"':
                quote, quoted = char, True
            elif char == '\\' and index + 1 < len(line):
                index += 1
                word += line[index]
            elif char == '#' and not word and not quoted:
                break
            elif char == '$' and line[index + 1:index + 2] == '{' and '}' in line[index:]:
                end = line.index('}', index)
                word += line[index:end + 1]
                index = end
            elif char in ' \t;{}':
                if word or quoted:
                    words.append(word)
                word, quoted = '', False
                if char in ';{}':
                    commands.append(words)
                    words = []
            else:
                word += char
            index += 1
        if word or quoted:
            words.append(word)
        commands.append(words)
        for words in commands:
            while words and words[0] in GRUB_KEYWORDS:
                words = words[1:]
            if words:
                yield number, words


class Check:
    def __init__(self, release, kind, kernel):
        self.release, self.kind = release, kind
        self.kernel = kernel.read_bytes() if kernel else None
        self.rows = []
        self.pin = PIN
        self.found = {'kernel': 0, 'uki': 0, 'loader-ours': 0, 'loader-conf': 0}
        self.signers = load_signers()

    def signed(self, label, data):
        """Refuse a PE file a distribution signed, and one the check cannot read as a signed
        program (it fails closed); True when it refused."""
        who, unreadable = distributor_signer(data, self.signers)
        if who:
            self.foreign('signed', label, f'an EFI program a distribution signed: {who}')
        elif unreadable:
            self.foreign('unreadable', label, f'a PE file the check cannot read as a signed program ({unreadable})')
        return bool(who or unreadable)

    def row(self, verdict, kind, label, detail):
        self.rows.append((verdict, kind, label, detail))

    def foreign(self, kind, label, detail):
        self.row('FOREIGN', kind, label, detail)

    # -- the kernel files ------------------------------------------------------------------
    def our_kernel(self, label, data):
        version = kernel_version(data)
        if version is None:
            self.foreign('kernel', label, 'named as our kernel but no bzImage')
        elif version.split(' ', 1)[0] != self.release:
            self.foreign('kernel', label, f'names version {version.split(" ", 1)[0]!r}')
        elif self.kernel is not None and data != self.kernel:
            self.foreign('kernel', label, 'is not the checked kernel byte for byte')
        else:
            self.found['kernel'] += 1
            self.row('ours', 'kernel', label, version.split(' (', 1)[0])

    def uki(self, label, data, place_ok):
        try:
            parts = sections(data)
        except ValueError as error:
            self.foreign('uki', label, f'unreadable PE file with a kernel: {error}')
            return
        name = parts.get(b'.uname', b'').decode('ascii', 'replace').strip('\0\n ')
        version = kernel_version(parts.get(b'.linux', b''))
        if not place_ok or self.kind != 'uki':
            self.foreign('uki', label, f'unified kernel image (.uname {name!r}) where none of ours belongs')
        elif name != self.release or version is None or version.split(' ', 1)[0] != self.release:
            self.foreign('uki', label, f'.uname {name!r}, kernel version {version!r}')
        elif self.kernel is not None and parts[b'.linux'] != self.kernel:
            self.foreign('uki', label, '.linux is not the checked kernel byte for byte')
        else:
            self.found['uki'] += 1
            self.row('ours', 'uki', label, f'.uname {name}')

    def program(self, label, data, our_kernel_place, uki_place, grub_image=False):
        """A file that may be a kernel, judged by its content."""
        if signatures.pe_image(data):
            self.signed(label, data)
        if our_kernel_place:
            self.our_kernel(label, data)
            return
        if signatures.pe_image(data):
            try:
                parts = sections(data)
            except ValueError:
                parts = {}
            if b'.linux' in parts:
                self.uki(label, data, uki_place)
                return
            if b'.vendor_cert' in parts:
                self.foreign('shim', label, 'a shim with an embedded vendor certificate')
                return
        version = kernel_version(data)
        if version == '' and grub_image:
            # GRUB's lnxboot.img: GRUB itself behind a Linux boot header, with no kernel version.
            self.row('loader', 'grub-image', label, "GRUB's own image behind a Linux boot header")
        elif version is not None:
            self.foreign('kernel', label, f'Linux kernel {version.split(" (", 1)[0]!r}')
        elif signatures.pe_image(data):
            self.row('loader', 'pe', label, 'EFI program without a kernel')

    # -- GRUB ------------------------------------------------------------------------------
    def grub(self, label, text):
        allowed = {f'vmlinuz-{self.release}', f'initrd.img-{self.release}', 'way.efi'}
        entries = []
        lines = text.splitlines()
        for number, words in grub_commands(text):
            command = words[0]
            line = lines[number - 1]
            if command in ('menuentry', 'submenu'):
                entries.append(re.sub(r"^\s*\w+\s+'([^']*)'.*", r'\1', line))
            # Assignments (set name=value, name=value) of the folder variables must name a grub
            # folder the check reads, as GRUB's own load.cfg does (prefix=($root)/grub); a
            # search that sets one (--set=prefix) is refused, its value being a device.
            pairs = [word.split('=', 1) for word in (words[1:] if command == 'set' else words[:1])
                     if '=' in word]
            searched = [word.split('=', 1)[-1] for word in words[1:] if word.startswith('--set=')] + \
                [after for before, after in zip(words, words[1:]) if before == '--set']
            wrong = [name for name, value in pairs if name in FOLDER_VARIABLES and
                     not re.fullmatch(r'(\([^)]*\))?(/boot)?/grub/?', value)]
            if FOLDER_VARIABLES & set(searched) or wrong:
                self.foreign('grub', f'{label}:{number}', f'{" ".join(words)}: sets the folder '
                             'GRUB reads further scripts from')
            elif command in SCRIPT_READERS:
                self.script(f'{label}:{number}', command, words[1:])
            elif command in OPAQUE:
                self.foreign('grub', f'{label}:{number}', f'{command}: GRUB text the check cannot read')
            elif command in LOADERS:
                files = [word for word in words[1:] if not word.startswith('-')][:1]
                if command.startswith('initrd') or command.startswith('module'):
                    files = [word for word in words[1:] if not word.startswith('-')]
                names = [PurePosixPath(word).name for word in files]
                if not names or any('$' in word for word in files) or set(names) - allowed:
                    self.foreign('grub', f'{label}:{number}', f'{command} {" ".join(files)}')
                else:
                    self.found['loader-ours'] += 1
                    self.row('ours', 'grub', f'{label}:{number}', f'{command} {" ".join(files)}')
        self.row('config', 'grub', label, 'entries: ' + ('; '.join(entries) or 'none'))

    def script(self, label, command, arguments):
        files = [word for word in arguments if not word.startswith('-')]
        if command == 'normal' and not files:
            return
        good = len(files) == 1
        if good:
            path = re.sub(r'^\([^)]*\)', '', files[0])
            folder, _, name = path.rpartition('/')
            parts = [part for part in folder.split('/') if part]
            # Any partition's grub folders are read (a device prefix may name which one).
            good = bool(re.fullmatch(r'[A-Za-z0-9._+-]+\.cfg', name)) and (
                folder in SCRIPT_FOLDERS or
                ('$' not in folder and '..' not in parts and
                 (parts[:1] == ['grub'] or parts[:2] == ['boot', 'grub'])))
        if good:
            self.row('ours', 'grub', label, f'{command} {files[0]}: a script the check reads')
        else:
            self.foreign('grub', label, f'{command} {" ".join(arguments)}: a script the check '
                         'does not read')

    # -- the EFI partition -----------------------------------------------------------------
    def efi(self, check, partition, prefix, budget, work):
        """The EFI partition holds exactly this project's boot chain, and nothing for a BIOS image.

        uki: the removable-path loader (a PE file with no kernel and no embedded vendor
        certificate: systemd-boot signed by this project), the current and the previous UKI, and
        systemd-boot's loader.conf naming one of them. No shim, no distributor GRUB, no MOK
        manager, no boot entry file, no configuration for another loader (owner decision 9).
        grub: no EFI program at all; the image boots by BIOS.
        """
        reader = check.VfatReader(partition, budget)
        for first, length, names in reader.files():
            label = prefix + '/' + '/'.join(names)
            folded = tuple(name.casefold() for name in names)
            target = work / 'member'
            reader.copy_file(first, length, target)
            data = target.read_bytes()
            target.unlink()
            if self.kind == 'uki' and folded == LOADER_CONF:
                self.found['loader-conf'] += 1
                self.loader_conf(label, data)
            elif self.kind == 'uki' and folded == REMOVABLE:
                self.removable(label, data)
            elif self.kind == 'uki' and folded in UKI_SLOTS:
                self.program(label, data, False, True)
            elif signatures.pe_image(data):
                self.program(label, data, False, False)
                self.foreign('efi', label, 'an EFI program outside this project\'s boot chain')
            elif folded[-1].endswith('.cfg'):
                self.grub(label, data.decode('utf-8', 'replace'))
                self.foreign('efi', label, 'loader configuration outside this project\'s boot chain')
            else:
                self.foreign('efi', label, 'a file outside this project\'s boot chain')

    def loader_conf(self, label, data):
        keys = {}
        for line in data.decode('utf-8', 'replace').splitlines():
            words = line.split(None, 1)
            if words and not words[0].startswith('#'):
                keys[words[0]] = words[1].strip() if len(words) > 1 else ''
        if set(keys) - LOADER_KEYS or keys.get('default') not in ('way.efi', 'way-previous.efi') or \
                keys.get('auto-entries') != 'no' or keys.get('auto-firmware') != 'no':
            self.foreign('entry', label, f'loader.conf is not ours: {keys}')
        else:
            self.row('ours', 'entry', label, f"systemd-boot default {keys['default']}")

    def removable(self, label, data):
        if self.signed(label, data):
            return
        try:
            parts = sections(data)
        except ValueError as error:
            self.foreign('efi', label, f'unreadable removable-path loader: {error}')
            return
        if b'.linux' in parts or kernel_version(data) is not None:
            self.foreign('efi', label, 'the removable path holds a kernel, not the loader')
        elif b'.vendor_cert' in parts:
            self.foreign('efi', label, 'a shim with an embedded vendor certificate')
        elif b'.sdmagic' not in parts:
            self.foreign('efi', label, 'the removable path holds no systemd-boot')
        else:
            self.row('ours', 'loader', label, 'systemd-boot (its signature: the release audit)')

    # -- ext4 ------------------------------------------------------------------------------
    def ext4(self, check, partition, prefix):
        system = ext4.Ext4(partition)
        try:
            self._ext4(system, prefix)
        except ext4.Unsupported as error:
            raise RuntimeError(f'{prefix} {error}') from error
        finally:
            system.close()

    def _ext4(self, system, prefix):
        top = {name: (number, kind) for number, kind, name in system.entries(system.inode(2))}
        root = 'etc' in top and 'usr' in top
        area = ('boot',) if root else ()

        def lookup(names):
            number = 2
            for name in names:
                found = {n: (i, k) for i, k, n in system.entries(system.inode(number))}.get(name)
                if found is None or found[1] != stat.S_IFDIR and name != names[-1]:
                    return None, None
                number = found[0]
            return number, system.inode(number)

        def listing(names):
            number, inode = lookup(names)
            if inode is None or not stat.S_ISDIR(inode.mode):
                return []
            return list(system.entries(inode))

        def link_target(inode):
            if inode.size < 60 and not inode.flags & ext4.EXTENTS_FL:
                return inode.block[:inode.size].decode('utf-8', 'replace')
            return system.read(inode).decode('utf-8', 'replace')

        boot_label = prefix + ('/boot' if root else '')
        ours = {p + self.release for p in OURS_PREFIX}
        for number, kind, name in listing(area):
            label = f'{boot_label}/{name}'
            if kind == stat.S_IFLNK:
                target = link_target(system.inode(number))
                if PurePosixPath(target).name not in ours:
                    self.foreign('link', label, f'-> {target}')
                else:
                    self.row('ours', 'link', label, f'-> {target}')
            elif kind == stat.S_IFREG and name in ours:
                if not name.startswith('vmlinuz-'):
                    self.row('ours', 'file', label, 'companion of our kernel')
            elif KERNEL_NAMES.match(name) and name not in ('grub', 'efi'):
                self.foreign('file', label, 'kernel, initrd or kernel companion by name')
        if root:
            for tree in (('usr', 'lib', 'modules'), ('lib', 'modules')):
                for _, kind, name in listing(tree):
                    label = f"{prefix}/{'/'.join(tree)}/{name}"
                    if name == self.release and kind == stat.S_IFDIR:
                        self.row('ours', 'modules', label, 'our module tree')
                    else:
                        self.foreign('modules', label, 'module tree of another kernel')
            for _, _, name in listing(('var', 'lib', 'initramfs-tools')):
                if name != self.release:
                    self.foreign('initramfs', f'{prefix}/var/lib/initramfs-tools/{name}',
                                 'initramfs-tools state of another kernel')
            for _, _, name in listing(('var', 'cache', 'apt', 'archives')):
                if name.endswith('.deb') and KERNEL_PACKAGE.fullmatch(name.split('_', 1)[0]):
                    self.foreign('package', f'{prefix}/var/cache/apt/archives/{name}', 'kernel package archive')
            self.packages(system, lookup, prefix)
            number, inode = lookup(PIN_PATH)
            pinned = inode is not None and stat.S_ISREG(inode.mode) and \
                system.read(inode) == self.pin.read_bytes()
            if pinned:
                self.row('ours', 'hold', prefix + '/' + '/'.join(PIN_PATH), 'APT pin keeps kernel packages out')
            else:
                self.foreign('hold', prefix + '/' + '/'.join(PIN_PATH),
                             f'the APT pin of {self.pin.relative_to(ROOT)} is missing or altered')
        # Every regular file: kernels, unified images and modules by content, GRUB configuration
        # by its place.
        for inode, names in system.files():
            label = prefix + '/' + '/'.join(names)
            in_area = not root or names[0] == 'boot'
            rel = names[1:] if root else names
            if names[-1].endswith('.cfg') and (in_area and 'grub' in rel[:-1] or
                                               root and names[0] == 'grub' and len(names) > 1):
                self.grub(label, system.read(inode).decode('utf-8', 'replace'))
                continue
            if INITRD_NAME.fullmatch(names[-1]):
                if not (in_area and len(rel) == 1 and names[-1] in ours):
                    self.foreign('file', label, 'initrd by name')
                continue
            # A module tree is judged whole above: ours by name, any other refused as a tree.
            if root and (names[:3] == ('usr', 'lib', 'modules') and len(names) > 4 or
                         names[:2] == ('lib', 'modules') and len(names) > 3):
                continue
            head = system.read(inode, CHUNK)
            kernelish = kernel_version(head) is not None or head[:2] == b'MZ'
            if head[:2] == b'MZ' and SIGNED_NAME.fullmatch(names[-1]):
                # A program by the name of a signed loader package's file (dpkg's alternatives
                # record of the same name is text, and no program).
                self.foreign('signed', label, "a program of a distribution's signed loader package, by its name")
            if kernelish:
                if inode.size > ext4.MAX_FILE:
                    raise RuntimeError(f'{label} is larger than the check reads')
                ours_place = in_area and len(rel) == 1 and names[-1] == f'vmlinuz-{self.release}'
                self.program(label, system.read(inode), ours_place, False,
                             grub_image=root and names[:3] == ('usr', 'lib', 'grub'))
            elif in_area and len(rel) == 1 and names[-1] == f'vmlinuz-{self.release}':
                self.our_kernel(label, head)
            elif signatures.relocatable(signatures.opening(
                    system.read(inode, CHUNK * 4) if signatures.packed(head) else head)):
                data = system.read(inode)
                try:
                    module = signatures.module_object(signatures.expand(data))
                except ValueError:
                    module = False
                if module:
                    self.foreign('module', label, 'kernel module outside our module tree')

    def packages(self, system, lookup, prefix):
        number, inode = lookup(('var', 'lib', 'dpkg', 'status'))
        if inode is None:
            raise RuntimeError(f'{prefix} has no dpkg database')
        for stanza in system.read(inode).decode('utf-8', 'replace').split('\n\n'):
            fields = dict(re.findall(r'^([A-Za-z-]+): ?(.*)$', stanza, re.M))
            name = fields.get('Package', '')
            source = fields.get('Source', '').split(' ', 1)[0]
            if KERNEL_PACKAGE.fullmatch(name) or source.endswith('-signed'):
                self.foreign('package', f'{prefix}/var/lib/dpkg/status:{name}',
                             f"{fields.get('Status', '?')} {fields.get('Version', '?')}" +
                             (f' (source {source})' if source else ''))

    # -- the disk --------------------------------------------------------------------------
    def image(self, image, scratch):
        check = bounded()
        info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)]))
        if info.get('format') != 'qcow2' or info.get('backing-filename'):
            raise RuntimeError('image must be a standalone qcow2')
        budget = check.ExpansionBudget(scratch)
        written = [0]
        with tempfile.TemporaryDirectory(prefix='preview-kernels-', dir=scratch) as temporary:
            work = Path(temporary)
            partition = work / 'partition'
            for index, start, size, kind in check.gpt_partitions(image, scratch, info['virtual-size']):
                prefix = f'p{index + 1}:'
                sector = check.nbd_bytes(image, scratch, start, 512)
                if sector[82:90] == b'FAT32   ':
                    check.ext4_partition(image, scratch, start, size, partition, written)
                    self.efi(check, partition, prefix, budget, work)
                elif check.nbd_bytes(image, scratch, start + 1080, 2) == b'\x53\xef':
                    check.ext4_partition(image, scratch, start, size, partition, written)
                    self.ext4(check, partition, prefix)
                elif kind == check.EFI_PARTITION:
                    raise RuntimeError('EFI partition is not FAT32')
                elif kind == BIOS_BOOT:
                    self.row('loader', 'partition', prefix.rstrip(':'), "GRUB's BIOS core image")
                else:
                    raise RuntimeError(f'{prefix} a partition the check cannot read')
                partition.unlink(missing_ok=True)
        if not self.found['kernel']:
            self.foreign('image', image.name, f'no /boot/vmlinuz-{self.release} of ours')
        if self.kind == 'uki' and self.found['uki'] != 2:
            self.foreign('image', image.name, 'not both UKI slots of ours (/EFI/Linux/way.efi and '
                         f"way-previous.efi): {self.found['uki']} found")
        if self.kind == 'uki' and not self.found['loader-conf']:
            self.foreign('image', image.name, "no loader/loader.conf of ours on the EFI partition "
                         "(systemd-boot would offer what it finds)")
        if not self.found['loader-ours']:
            self.foreign('image', image.name, 'no GRUB loader command starts our kernel (BIOS)')


BIOS_BOOT = bytes.fromhex('4861682149646f6e744e656564454649')


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('image')
    parser.add_argument('--release', required=True, help="this project's kernel release")
    parser.add_argument('--kind', required=True, choices=('grub', 'uki'),
                        help='grub: kernel and initrd through GRUB; uki: also /EFI/Linux/way.efi')
    parser.add_argument('--kernel', type=Path, help='the checked kernel, compared byte for byte '
                        '(every build gives it)')
    parser.add_argument('--version-only', action='store_true',
                        help='without --kernel: compare kernels by their version string alone')
    parser.add_argument('--list', action='store_true', help='print every row, not only refusals')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--pin', type=Path, default=PIN,
                        help="the APT pin the image must carry: image/guest/way-boot.pref (default) or "
                             "the Debian base's image/debian/way-boot.pref")
    args = parser.parse_args()
    if args.pin.resolve() not in [pin.resolve() for pin in PINS]:
        print('preview-kernels: ERROR --pin names neither base\'s pin', file=sys.stderr)
        return 2
    if not re.fullmatch(r'[0-9][0-9A-Za-z.+~_-]*', args.release):
        print('preview-kernels: ERROR invalid release name', file=sys.stderr)
        return 2
    if bool(args.kernel) == args.version_only:
        print('preview-kernels: ERROR give --kernel <the build\'s kernel file> (every build does), '
              'or --version-only to compare kernels by version string alone', file=sys.stderr)
        return 2
    if args.version_only:
        print('preview-kernels: WARNING --version-only: kernel bytes are NOT compared; any kernel '
              f'whose header names {args.release} passes as ours', file=sys.stderr)
    try:
        check = bounded()
        image = Path(args.image).resolve()
        if not image.is_relative_to(ROOT / 'local') and not image.is_relative_to(
                Path(ROOT / 'local').resolve()):
            raise ValueError('the image must be a file under local/')
        if not image.is_file():
            raise ValueError('the image is not a regular file')
        scratch = check.scratch_dir()
        check.check_disk_space(scratch)
        judge = Check(args.release, args.kind, args.kernel)
        judge.pin = args.pin.resolve()
        judge.image(image, scratch)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'preview-kernels: ERROR {error}', file=sys.stderr)
        return 2
    if args.report:
        args.report.write_text(''.join('\t'.join(row) + '\n' for row in judge.rows))
    for verdict, kind, label, detail in judge.rows:
        if args.list or verdict == 'FOREIGN':
            print(f'preview-kernels: {verdict} {kind} {label} ({detail})',
                  file=sys.stderr if verdict == 'FOREIGN' else sys.stdout)
    refused = [row for row in judge.rows if row[0] == 'FOREIGN']
    digest = hashlib.sha256(judge.kernel).hexdigest()[:16] if judge.kernel else \
        'NOT compared (--version-only)'
    if refused:
        print(f'preview-kernels: FAIL {len(refused)} foreign boot items in {image.name} '
              f'(release {args.release}, kind {args.kind})', file=sys.stderr)
        return 1
    print(f'preview-kernels: PASS {image.name}: only release {args.release} can boot '
          f"(kind {args.kind}; {judge.found['kernel']} kernel, {judge.found['uki']} UKI, "
          f"{judge.found['loader-ours']} GRUB loader lines; kernel bytes {digest})")
    return 0


if __name__ == '__main__':
    sys.exit(main())
