#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The tool root's host programs on the root's OWN Debian loader and libraries.

The host section (the programs before '[guest]' in tools/toolroot-packages.list) and the
kernel-rust section run on this machine, but Debian builds them to name the machine's loader,
/lib64/ld-linux-x86-64.so.2, and to find their libraries in the machine's folders. A wrapper
that starts a program through a loader by hand is not enough: the GCC driver, collect2, cargo
and rustc start their own programs (cc1, as, ld, rustc, ...) by path, and the kernel then loads
whatever loader the file names. So tools/fetch-toolroot.py rewrites the files themselves, once,
when it unpacks the root (seal_tree):

  - every program (an ELF file that names a loader) gets as its loader the [host-loader]
    section's ld-linux-x86-64.so.2 by its absolute path under the root's final location, and a
    run path (DT_RPATH, searched before LD_LIBRARY_PATH and before any library's own) of the
    section's library folders and the [host-loader] library folder, by absolute path;
  - every shared library with a DT_RUNPATH gets it as DT_RPATH, the same text (each entry must
    be $ORIGIN-relative), so that the program's run path also serves the library's own needs;
  - the [host-loader] loader itself searches neither /etc/ld.so.cache nor the machine's default
    folders and reads no /etc/ld.so.preload: those names become paths that cannot exist
    (under /dev, same length), so a library the root does not carry fails to load instead of
    being taken from the machine; the [host-run] loader (which tools/toolroot-run.sh, the
    wrappers' python3.13 and tests/way-tools/py313.sh start by hand, with --library-path) gets
    the same rewrite: without it, it read the machine's /etc/ld.so.preload into every [host-run]
    process and searched the machine's folders for a library it was asked to load (an NSS
    module, a dlopen() by name);
  - the [host-loader] C library's and the [host-run] C library's built-in character set module
    folder and its cache (the machine's /usr/lib/x86_64-linux-gnu/gconv, which glibc reads
    after GCONV_PATH's folders, and whose gconv-modules.cache it reads when GCONV_PATH is unset)
    become such paths too: a character set module is the root's, from the folder GCONV_PATH
    names (<root>/host-loader's for the host programs: toolroot-jail.py, toolroot_host_env,
    tools/toolroot_select.py host_env; <root>/host-run's for its programs: toolroot-run.sh), or
    one the C library builds in (UTF-8, ASCII, UCS), never a machine module or a machine
    gconv-modules file. The [host-run] C library is the one host-run's python3.13 (the wrappers'
    checker and jail) runs on; it is not relinked, only patched. Their built-in locale folder,
    locale archive and message catalog folder (/usr/lib/locale, its locale-archive,
    /usr/share/locale, with its locale.alias) become such paths too: the root carries no locale
    data, and every root program read the machine's (LANG=C.UTF-8 is not built into glibc 2.41:
    the machine's /usr/lib/locale/C.utf8 was read, even with LOCPATH set, which glibc searches
    before its built-in folder, not instead of it). A root program now runs in the built-in C
    locale whatever LANG names (LOCPATH still names a folder of the root's own, when one exists).
    Their time zone file and folder (/etc/localtime, /usr/share/zoneinfo) too: with TZ unset a
    root program runs in UTC, and a TZ is read as a rule (the wrappers and env.sh set TZ=UTC0);
  - the host section's and the [host-run] section's OpenSSL library (libcrypto.so.3) have the
    machine's folders built in: OPENSSLDIR /usr/lib/ssl (openssl.cnf, cert.pem, certs/,
    private/, ct_log_list.cnf, read at run time) and the provider and engine folders
    (MODULESDIR, ENGINESDIR, whose modules it loads: the machine's ossl-modules/legacy.so). They
    become such paths too: OpenSSL runs with its built-in defaults and providers, and a caller
    that needs a configuration or a loadable provider names the root's own with OPENSSL_CONF
    and OPENSSL_MODULES (tools/toolroot-bin/openssl; tests/way-tools/py313.sh for host-run's
    python3-cryptography, which loads the legacy provider at import). The host section's library
    is otherwise rewritten as any other of its libraries (a DT_RUNPATH, if it had one).

  - mtools, busybox-static and both GnuTLS libraries of the host programs name machine
    configuration files (/etc/mtools.conf, /etc/busybox.conf, /etc/gnutls/config, ...): those
    names become such paths too (PROGRAM_PATCHES), so the root's own configuration, or none,
    applies.

The rewrite of each file is a pure function of the Debian member's bytes, its path in the root
and the root's final location (expected()), so tools/toolroot-origin.py checks a rewritten file
against its pinned package by applying it again. <root>/host-loader/SEALED records the
location and every rewritten file. check_closure() is the fetch-time proof that every library a
rewritten file needs is found in its run path: nothing is left for the machine's folders.

The location is absolute, so a rewritten root is not moved: it is fetched for the place it will
have. To replace the shared root, fetch beside it for its path and exchange the two folders (GNU
mv 9.7 exchanges two existing folders only with -T; without it, it treats the second as the
folder to move into and fails):
    python3 -B tools/fetch-toolroot.py --offline --root local/toolroot-debian.new \
        --final-root "$PWD/local/toolroot-debian"
    mv -T --exchange local/toolroot-debian.new local/toolroot-debian
The same `mv -T --exchange` again rolls back. The wrappers refuse a root that is not rewritten
(tools/toolroot-select.sh, toolroot_own_loader), so a rollback to such a root goes with the code
that predates the rewrite.
"""
import hashlib
import os
import struct
from pathlib import Path

MULTIARCH = 'x86_64-linux-gnu'
SECTION_DIR = 'host-loader'
LOADER = f'{SECTION_DIR}/usr/lib/{MULTIARCH}/ld-linux-x86-64.so.2'
HOST_RUN_LOADER = f'host-run/usr/lib/{MULTIARCH}/ld-linux-x86-64.so.2'
LOADERS = (LOADER, HOST_RUN_LOADER)
SEALED = f'{SECTION_DIR}/SEALED'
LOADER_LIBS = f'{SECTION_DIR}/usr/lib/{MULTIARCH}'
# The parts of the root that are rewritten, and the library folders (root-relative) a program
# of each part searches, before the [host-loader] folder. '' is the host section: every path
# outside the folders of the other sections.
PART_LIBS = {
    'kernel-rust': (f'kernel-rust/usr/lib/{MULTIARCH}', f'usr/lib/{MULTIARCH}'),
    '': (f'usr/lib/{MULTIARCH}', f'usr/lib/{MULTIARCH}/systemd'),
}
OTHER_SECTIONS = ('guest', 'host-run', SECTION_DIR)
ELF_LIMIT = 1 << 31

PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_PHDR = 1, 2, 3, 6
PF_W, PF_R = 2, 4
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_RPATH, DT_RUNPATH = 0, 1, 5, 10, 15, 29
SHT_PROGBITS, SHT_STRTAB, SHT_DYNAMIC = 1, 3, 6
ET_EXEC, ET_DYN, EM_X86_64 = 2, 3, 62
EHDR, PHDR, SHDR, DYN = '<16sHHIQQQIHHHHHH', '<IIQQQQQQ', '<IIQQQQIIQQ', '<qQ'

# The loader's own search of the machine (glibc 2.41, Debian): its cache, its preload list and
# its default folders. Each must occur exactly as often as listed; each becomes the same number
# of bytes naming /dev/null or /dev (no user can create a file in either).
LOADER_PATCHES = (
    (b'/etc/ld.so.cache\0', 1),
    (b'/etc/ld.so.preload\0', 1),
    (b'/lib/x86_64-linux-gnu/\0/usr/lib/x86_64-linux-gnu/\0/lib/\0/usr/lib/\0', 2),
)


# The C libraries' built-in character set module folder and cache (glibc 2.41, Debian), each
# exactly once; blanked like the loader's names.
LIBC = f'{SECTION_DIR}/usr/lib/{MULTIARCH}/libc.so.6'
HOST_RUN_LIBC = f'host-run/usr/lib/{MULTIARCH}/libc.so.6'
LIBCS = (LIBC, HOST_RUN_LIBC)
LIBC_PATCHES = (
    (b'/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache\0', 1),
    (b'/usr/lib/x86_64-linux-gnu/gconv\0', 1),
    # The built-in locale archive and folder (setlocale), and the message catalog folder that
    # gettext and the locale alias file are read from.
    (b'/usr/lib/locale/locale-archive\0', 1),
    (b'/usr/lib/locale\0', 1),
    (b'/usr/share/locale\0', 2),
    # The time zone files: the default zone (TZ unset) and the folder a TZ's zone file is read
    # from. glibc tries a TZ value as a file name there first (TZ=UTC0 opened
    # /usr/share/zoneinfo/UTC0) before it reads the value as a rule.
    (b'/usr/share/zoneinfo\0', 1),
    (b'/etc/localtime\0', 1),
)

# The OpenSSL libraries' built-in folders (OpenSSL 3.5, Debian): OPENSSLDIR and the files under
# it that libcrypto names by itself, the provider folder and the engine folder, each exactly
# once; blanked like the loader's names. (The version text 'OPENSSLDIR: "/usr/lib/ssl"' that
# `openssl version -d` prints is no path that is opened, and is left.)
CRYPTO = f'usr/lib/{MULTIARCH}/libcrypto.so.3'
HOST_RUN_CRYPTO = f'host-run/usr/lib/{MULTIARCH}/libcrypto.so.3'
CRYPTOS = (CRYPTO, HOST_RUN_CRYPTO)

# Machine configuration files other root programs and libraries name by themselves (Debian 13),
# each exactly once; blanked like the loader's names, so the root's own (or none) applies:
#   mtools (mcopy, mformat, ... are its links): /etc/mtools.conf, /etc/default/mtools.conf and
#     the old /etc/mtools and /etc/default/mtools (the callers' environment names the root's own etc/mtools.conf as
#     MTOOLSRC); and the home file: mtools reads $HOME/.mtoolsrc as well as MTOOLSRC, so the name
#     it appends to the home folder becomes "/" (the folder itself: its read gives EISDIR, no
#     content, and mtools goes on);
#   busybox-static (the wrappers' od and sha256sum, the guests' initramfs): /etc/busybox.conf,
#     whose applet permissions it applies when run by a user (a guest's pid 1 is root and never
#     reads it);
#   GnuTLS of [host-loader] (the TLS of the host programs' network fetches) and of [host-run]
#     (QEMU's): the system priority file /etc/gnutls/config.
PROGRAM_PATCHES = {
    'usr/bin/mtools': ((b'/etc/mtools.conf\0', 1), (b'/etc/default/mtools.conf\0', 1), (b'/etc/mtools\0', 1),
                       (b'/etc/default/mtools\0', 1),
                       (b'/.mtoolsrc\0', 1, b'/' + b'\0' * 10)),
    'usr/bin/busybox': ((b'/etc/busybox.conf\0', 1),),
    f'{SECTION_DIR}/usr/lib/{MULTIARCH}/libgnutls.so.30.40.3': ((b'/etc/gnutls/config\0', 1),),
    f'host-run/usr/lib/{MULTIARCH}/libgnutls.so.30.40.3': ((b'/etc/gnutls/config\0', 1),),
}
CRYPTO_PATCHES = (
    (b'/usr/lib/ssl\0', 1),
    (b'/usr/lib/ssl/cert.pem\0', 1),
    (b'/usr/lib/ssl/certs\0', 1),
    (b'/usr/lib/ssl/ct_log_list.cnf\0', 1),
    (b'/usr/lib/ssl/private\0', 1),
    (b'/usr/lib/x86_64-linux-gnu/ossl-modules\0', 1),
    (b'/usr/lib/x86_64-linux-gnu/engines-3\0', 1),
)


class Refusal(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def _blank(text):
    """The same number of bytes naming no file: a file name under /dev/null, a folder /dev."""
    parts = []
    for piece in text.split(b'\0'):
        if not piece:
            parts.append(piece)
        elif piece.endswith(b'/'):
            parts.append(b'/dev/' + b'/' * (len(piece) - 5))
        else:
            parts.append(b'/dev/null' + b'/' * (len(piece) - 9))
    out = b'\0'.join(parts)
    assert len(out) == len(text)
    return out


def _patch(data, rel, patches, kind):
    """Each (pattern, count[, replacement]): the pattern exactly count times, replaced by its
    blank (_blank) or by the given bytes of the same length."""
    for pattern, count, *given in patches:
        what = pattern.split(b'\0', 1)[0].decode('ascii')
        found = data.count(pattern)
        require(found == count,
                f'{rel}: {what} found {found} times, not {count}: not the {kind} this rewrite knows')
        replacement = given[0] if given else _blank(pattern)
        require(len(replacement) == len(pattern), f'{rel}: the replacement of {what} has another length')
        data = data.replace(pattern, replacement)
    return data


def patch_loader(data, rel=LOADER):
    return _patch(data, rel, LOADER_PATCHES, 'loader')


def patch_libc(data, rel=LIBC):
    return _patch(data, rel, LIBC_PATCHES, 'C library')


def patch_crypto(data, rel=CRYPTO):
    return _patch(data, rel, CRYPTO_PATCHES, 'OpenSSL library')


class Elf:
    """The program headers, dynamic entries and section headers of one ELF64 x86-64 file."""

    def __init__(self, data, name):
        self.data, self.name = data, name
        require(len(data) >= 64 and data[:4] == b'\x7fELF', f'{name}: not an ELF file')
        require(data[4] == 2 and data[5] == 1, f'{name}: not a 64-bit little-endian ELF file')
        hdr = struct.unpack_from(EHDR, data, 0)
        (_ident, self.e_type, machine, _version, _entry, self.phoff, self.shoff, _flags,
         _ehsize, phentsize, self.phnum, shentsize, self.shnum, _shstrndx) = hdr
        require(machine == EM_X86_64, f'{name}: not an x86-64 file')
        require(phentsize == 56 and self.phoff + 56 * self.phnum <= len(data),
                f'{name}: program headers outside the file')
        require(self.shnum == 0 or (shentsize == 64 and self.shoff + 64 * self.shnum <= len(data)),
                f'{name}: section headers outside the file')
        self.phdrs = [list(struct.unpack_from(PHDR, data, self.phoff + 56 * i))
                      for i in range(self.phnum)]
        self.loads = [p for p in self.phdrs if p[0] == PT_LOAD]
        self.interp = None
        for p in self.phdrs:
            if p[0] == PT_INTERP:
                require(p[2] + p[5] <= len(data) and p[5] > 0, f'{name}: loader name outside the file')
                self.interp = data[p[2]:p[2] + p[5]].split(b'\0', 1)[0].decode('ascii')
        dynamic = [p for p in self.phdrs if p[0] == PT_DYNAMIC]
        require(len(dynamic) <= 1, f'{name}: more than one dynamic segment')
        self.dyn_phdr = dynamic[0] if dynamic else None
        self.dyn, self.dyn_offsets = [], []
        self.strtab = self.strsz = None
        if self.dyn_phdr is None:
            return
        offset, end = self.dyn_phdr[2], self.dyn_phdr[2] + self.dyn_phdr[5]
        require(end <= len(data), f'{name}: dynamic segment outside the file')
        while offset + 16 <= end:
            tag, value = struct.unpack_from(DYN, data, offset)
            self.dyn.append((tag, value))
            self.dyn_offsets.append(offset)
            offset += 16
            if tag == DT_NULL:
                break
        require(self.dyn and self.dyn[-1][0] == DT_NULL, f'{name}: dynamic section without its end')
        values = dict(self.dyn)
        if DT_STRTAB in values:
            self.strtab, self.strsz = values[DT_STRTAB], values.get(DT_STRSZ)
            require(self.strsz is not None, f'{name}: string table without a size')
            self.strtab_offset = self.file_offset(self.strtab, self.strsz)

    def file_offset(self, vaddr, size):
        for p in self.loads:
            if p[3] <= vaddr and vaddr + size <= p[3] + p[5]:
                return p[2] + (vaddr - p[3])
        raise Refusal(f'{self.name}: address {vaddr:#x} outside the file')

    def text(self, index):
        table = self.data[self.strtab_offset:self.strtab_offset + self.strsz]
        require(index < len(table), f'{self.name}: string index outside the table')
        return table[index:].split(b'\0', 1)[0].decode('utf-8')

    def entries(self, tag):
        return [self.text(value) for t, value in self.dyn if t == tag]

    @property
    def needed(self):
        return self.entries(DT_NEEDED)

    def path_list(self, tag):
        return [p for text in self.entries(tag) for p in text.split(':') if p]


def _align(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def relink_program(data, name, interp, rpath):
    """The program with <interp> as its loader and <rpath> as its only run path (DT_RPATH; a
    DT_RUNPATH goes). Its program headers, dynamic entries, string table and loader name are
    written into one new read-write segment after every other, which the header and the
    PT_PHDR, PT_INTERP and PT_DYNAMIC entries name; the old ones stay as unused bytes."""
    elf = Elf(data, name)
    require(elf.interp is not None and elf.dyn_phdr is not None and elf.strtab is not None,
            f'{name}: not a dynamically linked program')
    require(sum(1 for p in elf.phdrs if p[0] == PT_PHDR) == 1, f'{name}: no single PT_PHDR entry')
    require(elf.loads, f'{name}: no loadable segment')
    page = max(4096, max(p[7] for p in elf.loads))
    first = elf.loads[0]
    delta = first[3] - first[2]
    require(delta % page == 0, f'{name}: first segment not page-congruent')
    top = max(p[3] + p[6] for p in elf.loads)
    offset = _align(max(len(data), top - delta), page)
    vaddr = offset + delta

    strings = data[elf.strtab_offset:elf.strtab_offset + elf.strsz]
    rpath_index = len(strings)
    strings += rpath.encode('utf-8') + b'\0'
    phnum = elf.phnum + 1
    dyn_at = _align(56 * phnum, 16)
    dyn = [(t, v) for t, v in elf.dyn if t not in (DT_RPATH, DT_RUNPATH, DT_NULL)]
    dyn.append((DT_RPATH, rpath_index))
    dyn.append((DT_NULL, 0))
    str_at = dyn_at + 16 * len(dyn)
    interp_at = str_at + len(strings)
    interp_bytes = interp.encode('ascii') + b'\0'
    size = interp_at + len(interp_bytes)
    dyn = [(t, vaddr + str_at if t == DT_STRTAB else len(strings) if t == DT_STRSZ else v)
           for t, v in dyn]

    phdrs = []
    last_load = max(i for i, p in enumerate(elf.phdrs) if p[0] == PT_LOAD)
    for index, p in enumerate(elf.phdrs):
        p = list(p)
        if p[0] == PT_PHDR:
            p[2:7] = [offset, vaddr, vaddr, 56 * phnum, 56 * phnum]
        elif p[0] == PT_INTERP:
            p[2:7] = [offset + interp_at, vaddr + interp_at, vaddr + interp_at,
                      len(interp_bytes), len(interp_bytes)]
        elif p[0] == PT_DYNAMIC:
            p[2:7] = [offset + dyn_at, vaddr + dyn_at, vaddr + dyn_at, 16 * len(dyn), 16 * len(dyn)]
        phdrs.append(p)
        if index == last_load:
            phdrs.append([PT_LOAD, PF_R | PF_W, offset, vaddr, vaddr, size, size, page])

    segment = bytearray(size)
    for index, p in enumerate(phdrs):
        struct.pack_into(PHDR, segment, 56 * index, *p)
    for index, (tag, value) in enumerate(dyn):
        struct.pack_into(DYN, segment, dyn_at + 16 * index, tag, value)
    segment[str_at:str_at + len(strings)] = strings
    segment[interp_at:interp_at + len(interp_bytes)] = interp_bytes

    out = bytearray(data)
    struct.pack_into('<Q', out, 32, offset)
    struct.pack_into('<H', out, 56, phnum)
    # The section headers of the moved parts follow them (debuggers and readers use them).
    old_interp = next(p for p in elf.phdrs if p[0] == PT_INTERP)
    moved = {
        (SHT_PROGBITS, old_interp[3]): (vaddr + interp_at, len(interp_bytes)),
        (SHT_DYNAMIC, elf.dyn_phdr[3]): (vaddr + dyn_at, 16 * len(dyn)),
        (SHT_STRTAB, elf.strtab): (vaddr + str_at, len(strings)),
    }
    for index in range(elf.shnum):
        at = elf.shoff + 64 * index
        sh = list(struct.unpack_from(SHDR, out, at))
        key = (sh[1], sh[3])
        if sh[3] and key in moved:
            new_addr, new_size = moved.pop(key)
            sh[3], sh[4], sh[5] = new_addr, offset + (new_addr - vaddr), new_size
            struct.pack_into(SHDR, out, at, *sh)
    out += bytes(offset - len(out))
    out += segment
    return bytes(out)


def runpath_as_rpath(data, name):
    """A shared library's DT_RUNPATH entry as DT_RPATH, in place (the same string). Only
    $ORIGIN-relative entries, and never both tags."""
    elf = Elf(data, name)
    tags = [t for t, _ in elf.dyn]
    if DT_RUNPATH not in tags:
        return None
    require(DT_RPATH not in tags and tags.count(DT_RUNPATH) == 1,
            f'{name}: both DT_RPATH and DT_RUNPATH, or more than one')
    for entry in elf.path_list(DT_RUNPATH):
        require(entry.startswith(('$ORIGIN/', '${ORIGIN}/')) or entry in ('$ORIGIN', '${ORIGIN}'),
                f'{name}: library run path entry {entry!r} is not $ORIGIN-relative')
    out = bytearray(data)
    at = elf.dyn_offsets[tags.index(DT_RUNPATH)]
    struct.pack_into('<q', out, at, DT_RPATH)
    return bytes(out)


def part_of(rel):
    """The rewritten part a root-relative path lies in ('' or 'kernel-rust'), or None."""
    head = rel.split('/', 1)[0]
    if head in OTHER_SECTIONS:
        return None
    return 'kernel-rust' if head == 'kernel-rust' else ''


def program_rpath(rel, elf, location):
    """The run path of a program: its own entries ($ORIGIN-relative ones kept; an absolute one
    taken inside the same part of the root), then the part's library folders and the
    [host-loader] folder, each once, by absolute path under the root's final location."""
    part = part_of(rel)
    base = f'{location}/{part}' if part else location
    out = []
    for entry in elf.path_list(DT_RUNPATH) + elf.path_list(DT_RPATH):
        if entry.startswith('$ORIGIN') or entry.startswith('${ORIGIN}'):
            out.append(entry)
        else:
            require(entry.startswith('/') and '..' not in entry.split('/'),
                    f'{rel}: run path entry {entry!r} is neither $ORIGIN-relative nor absolute')
            out.append(base + entry.rstrip('/'))
    out += [f'{location}/{folder}' for folder in PART_LIBS[part]]
    out.append(f'{location}/{LOADER_LIBS}')
    seen, unique = set(), []
    for entry in out:
        if entry not in seen:
            seen.add(entry)
            unique.append(entry)
    return ':'.join(unique)


def expected(data, rel, location):
    """What the root holds at <rel> for a member with these bytes: the rewritten bytes, or
    None when the file is not rewritten."""
    if rel in LOADERS:
        return patch_loader(data, rel)
    if rel in LIBCS:
        return patch_libc(data, rel)
    # The OpenSSL libraries and the configuration-reading programs and libraries: blanked first;
    # a host-section file is then rewritten as any other.
    patched = patch_crypto(data, rel) if rel in CRYPTOS else None
    if rel in PROGRAM_PATCHES:
        patched = _patch(data, rel, PROGRAM_PATCHES[rel], 'program')
    if patched is not None:
        data = patched
    if part_of(rel) is None or data[:4] != b'\x7fELF':
        return patched
    try:
        elf = Elf(data, rel)
    except Refusal:
        return patched
    if elf.e_type not in (ET_EXEC, ET_DYN) or elf.dyn_phdr is None:
        return patched
    if elf.interp is not None:
        return relink_program(data, rel, f'{location}/{LOADER}', program_rpath(rel, elf, location))
    rewritten = runpath_as_rpath(data, rel)
    return patched if rewritten is None else rewritten


def check_location(location):
    require(os.path.isabs(location) and os.path.normpath(location) == location and
            ':' not in location and '$' not in location and len(location) < 3000,
            f'the root location {location!r} is not a plain absolute path')


def _files(root, sections=OTHER_SECTIONS):
    for dirpath, dirs, files in os.walk(root):
        dirs.sort()
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir == '.':
            dirs[:] = [d for d in dirs if d not in sections]
        for fname in sorted(files):
            path = os.path.join(dirpath, fname)
            rel = os.path.normpath(os.path.join(rel_dir, fname))
            st = os.lstat(path)
            if os.path.islink(path) or not (st.st_mode & 0o170000 == 0o100000):
                continue
            yield rel, path, st


def seal_tree(root, location):
    """Rewrite every file of the host and kernel-rust parts, the [host-loader] loader and C
    library, the [host-run] loader and C library (when the root has that section), both OpenSSL
    libraries and the files of PROGRAM_PATCHES (when the root carries them) in the unpacked tree
    <root>, for a root that will
    live at <location>; write host-loader/SEALED.
    Returns the rewritten paths."""
    check_location(location)
    root = Path(root)
    loader = root / LOADER
    require(loader.is_file() and not loader.is_symlink(), f'no {LOADER}: the [host-loader] section lacks libc6')
    libc = root / LIBC
    require(libc.is_file() and not libc.is_symlink(), f'no {LIBC}: the [host-loader] section lacks libc6')
    targets = [(LOADER, str(loader), loader.lstat()), (LIBC, str(libc), libc.lstat())]
    run_libc = root / HOST_RUN_LIBC
    if (run_libc.parent / 'ld-linux-x86-64.so.2').exists() or run_libc.exists():
        require(run_libc.is_file() and not run_libc.is_symlink(),
                f'no {HOST_RUN_LIBC}: the [host-run] section lacks libc6')
        targets.append((HOST_RUN_LIBC, str(run_libc), run_libc.lstat()))
        run_loader = root / HOST_RUN_LOADER
        require(run_loader.is_file() and not run_loader.is_symlink(),
                f'no regular {HOST_RUN_LOADER}: the [host-run] section lacks libc6')
        targets.append((HOST_RUN_LOADER, str(run_loader), run_loader.lstat()))
    # The [host-run] OpenSSL library (the host section's is one of _files()): a regular file when
    # the section carries it.
    run_crypto = root / HOST_RUN_CRYPTO
    if os.path.lexists(run_crypto):
        require(run_crypto.is_file() and not run_crypto.is_symlink(),
                f'{HOST_RUN_CRYPTO} is not a regular file')
        targets.append((HOST_RUN_CRYPTO, str(run_crypto), run_crypto.lstat()))
    crypto = root / CRYPTO
    require(not os.path.lexists(crypto) or (crypto.is_file() and not crypto.is_symlink()),
            f'{CRYPTO} is not a regular file')
    # The other sections' files with machine configuration names (the host section's are among
    # _files()): regular files when the section carries them.
    for rel in PROGRAM_PATCHES:
        path = root / rel
        if part_of(rel) is None and os.path.lexists(path):
            require(path.is_file() and not path.is_symlink(), f'{rel} is not a regular file')
            targets.append((rel, str(path), path.lstat()))
        elif part_of(rel) is not None:
            require(not os.path.lexists(path) or (path.is_file() and not path.is_symlink()),
                    f'{rel} is not a regular file')
    targets += list(_files(root))
    lines, sealed = [f'location {location}\n'], []
    for rel, path, st in targets:
        with open(path, 'rb') as handle:
            head = handle.read(4)
        if head != b'\x7fELF' or st.st_size > ELF_LIMIT:
            continue
        data = Path(path).read_bytes()
        new = expected(data, rel, location)
        if new is None or new == data:
            continue
        temp = f'{path}.way-seal'
        with open(temp, 'xb') as handle:
            handle.write(new)
        os.chmod(temp, st.st_mode & 0o7777)
        os.replace(temp, path)
        lines.append(f'{hashlib.sha256(new).hexdigest()} {hashlib.sha256(data).hexdigest()} {rel}\n')
        sealed.append(rel)
    (root / SEALED).write_text(''.join(lines), encoding='utf-8')
    return sealed


def read_sealed(root):
    """(location, {rel: (sealed sha256, member sha256)}) from <root>/host-loader/SEALED."""
    text = (Path(root) / SEALED).read_text(encoding='utf-8')
    lines = text.splitlines()
    require(lines and lines[0].startswith('location /'), f'{SEALED}: no location line')
    location = lines[0][len('location '):]
    check_location(location)
    files = {}
    for line in lines[1:]:
        new, old, rel = line.split(' ', 2)
        files[rel] = (new, old)
    return location, files


def check_closure(root, location):
    """Refuse a sealed tree in which a rewritten file needs a library that its run path (and the
    program run path of its part) does not hold. Returns the number of files checked."""
    root = Path(root)
    problems, checked = [], 0
    # The rewritten parts and the [host-loader] libraries they load (searched, as from a host
    # program, in the host section's folders and the [host-loader] folder).
    for rel, path, _st in _files(root, ('guest', 'host-run')):
        with open(path, 'rb') as handle:
            if handle.read(4) != b'\x7fELF':
                continue
        try:
            elf = Elf(Path(path).read_bytes(), rel)
        except Refusal:
            continue
        if elf.dyn_phdr is None or elf.strtab is None or elf.e_type not in (ET_EXEC, ET_DYN):
            continue
        checked += 1
        if rel.split('/', 1)[0] != SECTION_DIR:
            require(DT_RUNPATH not in [t for t, _ in elf.dyn], f'{rel}: a DT_RUNPATH is left')
            if elf.interp is not None:
                require(elf.interp == f'{location}/{LOADER}', f'{rel}: loader {elf.interp}, not the root\'s')
        folders = []
        for entry in elf.path_list(DT_RPATH) + elf.path_list(DT_RUNPATH):
            entry = entry.replace('${ORIGIN}', '$ORIGIN').replace('$ORIGIN', os.path.dirname(f'{location}/{rel}'))
            folders.append(entry)
        part = part_of(rel) or ''
        folders += [f'{location}/{folder}' for folder in PART_LIBS[part]] + [f'{location}/{LOADER_LIBS}']
        for name in elf.needed:
            found = False
            for folder in folders:
                require(folder == location or folder.startswith(location + '/'),
                        f'{rel}: run path entry {folder} outside the root')
                candidate = root / os.path.relpath(os.path.normpath(folder), location) / name
                if candidate.exists():
                    real = candidate.resolve()
                    require(real == root.resolve() or root.resolve() in real.parents,
                            f'{rel}: its {name} in {folder} leads outside the root ({real})')
                    found = True
                    break
            if not found:
                problems.append(f'{rel} needs {name}')
    require(not problems, 'libraries the root does not carry (add their packages to [host-loader]): '
            + '; '.join(problems[:40]) + (f' (+{len(problems) - 40} more)' if len(problems) > 40 else ''))
    return checked
