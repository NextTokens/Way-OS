#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge one built ELF file against its row of the linkage policy (image/programs.policy).

  linkpolicy.py [--policy FILE] [--expect target|host] [--forbid PREFIX ...] PROGRAM FILE
  linkpolicy.py [--policy FILE] --rows      every row: name, recipe, built path (tab-separated)
  linkpolicy.py [--policy FILE] --check     the policy file alone
  linkpolicy.py --describe FILE             what the file shows, judged against no row

The file may come out of a guest's image, so it is the other side's word. It is read by this
program alone (no tool is run on it), within fixed bounds, and every offset and count in it
is checked before it is used: a malformed file is refused with one line that says why, never
followed. The process sets its core limit to exactly 1 byte, soft and hard, before it reads a
byte, and reads nothing when it cannot.

What each rule proves, and what it only finds evidence of, is in docs/interfaces/way-linkpolicy.md.

Exit status: 0 the file holds its row; 1 it does not (each failed rule named); 2 usage or a
policy file that is not well formed; 3 the file was refused (malformed or out of bounds).
"""
import argparse
import os
import re
import resource
import stat
import struct
import sys

# Bounds on what is read. The largest program of the policy is about 15 MB.
MAX_FILE = 256 << 20
MAX_PHNUM = 128
MAX_SHNUM = 4096
MAX_DYNAMIC = 4096
MAX_VERNEED_FILES = 256
MAX_VERNEED_AUX = 4096
MAX_SYMBOLS = 4_000_000
MAX_NOTES = 256
MAX_STRING = 4096

ET_EXEC, ET_DYN = 2, 3
EM_X86_64 = 62
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE = 1, 2, 3, 4
PT_GNU_STACK, PT_GNU_RELRO, PT_GNU_PROPERTY = 0x6474E551, 0x6474E552, 0x6474E553
PF_X, PF_W = 1, 2
SHT_NOBITS, SHT_SYMTAB, SHT_STRTAB, SHT_DYNSYM = 8, 2, 3, 11
SHF_COMPRESSED = 0x800
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ = 0, 1, 5, 10
DT_RPATH, DT_BIND_NOW, DT_RUNPATH, DT_FLAGS = 15, 24, 29, 30
DT_FLAGS_1, DT_VERNEED, DT_VERNEEDNUM = 0x6FFFFFFB, 0x6FFFFFFE, 0x6FFFFFFF
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000
NT_GNU_BUILD_ID, NT_GNU_PROPERTY_TYPE_0 = 3, 5
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
X86_FEATURE_1_IBT, X86_FEATURE_1_SHSTK = 1, 2

KINDS = ('pie', 'static-pie', 'static', 'shared')
LANGS = ('c', 'rust')
REQUIRES = ('cet', 'stack-protector', 'fortify')
RECIPES = ('w1', 'auditlog', 'ask', 'agentic', 'desktop', 'prompt', 'image')
# Absolute paths of a build machine that no file of ours may hold; the build's own folders are
# added with --forbid. /home/build is the neutral name the home folder is remapped to.
FORBIDDEN = (b'/home/', b'/root/', b'/data/', b'/mnt/', b'/media/', b'/srv/', b'/tmp/',
             b'/var/tmp/', b'/run/user/')
ALLOWED_HOME = b'/home/build'
# What may follow a path where it ends: anything but a character of a file name.
PATH_END = {b''} | {bytes([c]) for c in range(256)
                    if not (chr(c).isalnum() and c < 128) and chr(c) not in '._-'}


class Refused(Exception):
    """The file is not one this program reads: malformed, or beyond a bound."""


class PolicyError(Exception):
    """The policy file is not well formed."""


# ---------------------------------------------------------------------------------- policy

ROW_KEYS = {'recipe', 'built', 'path', 'lang', 'kind', 'reason', 'loader', 'needed', 'glibc',
            'require'}
HOST_KEYS = {'host.kind', 'host.loader', 'host.needed', 'host.glibc', 'host.require',
             'host.reason'}
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
SONAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,127}')
VERSION = re.compile(r'(\d{1,3})\.(\d{1,3})(?:\.(\d{1,3}))?')


def version_key(text):
    match = VERSION.fullmatch(text)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)


def parse_policy(text):
    rows = {}
    current = None
    for number, raw in enumerate(text.split('\n'), 1):
        line = raw.strip()
        where = f'line {number}'
        if not line or line.startswith('#'):
            continue
        if line.startswith('['):
            if not line.endswith(']') or not NAME.fullmatch(line[1:-1]):
                raise PolicyError(f'{where}: a section is [<program name>]')
            name = line[1:-1]
            if name in rows:
                raise PolicyError(f'{where}: a second row for {name}')
            current = rows[name] = {'name': name, 'line': number}
            continue
        key, sep, value = line.partition('=')
        key, value = key.strip(), value.strip()
        if not sep or not key or not value:
            raise PolicyError(f'{where}: expected "key = value"')
        if current is None:
            raise PolicyError(f'{where}: "{key}" before the first row')
        if key not in ROW_KEYS and key not in HOST_KEYS:
            raise PolicyError(f'{where}: unknown field "{key}"')
        if key in current:
            raise PolicyError(f'{where}: "{key}" given twice for {current["name"]}')
        current[key] = value
    if not rows:
        raise PolicyError('no row')
    paths = {}
    for row in rows.values():
        check_row(row)
        if row['path'] in paths:
            raise PolicyError(f'{row["name"]}: installed at the same path as {paths[row["path"]]}')
        paths[row['path']] = row['name']
    return rows


def expectation(row, prefix):
    """The expectation the row states, with prefix '' (target) or 'host.' (the host build).

    A host expectation takes each field from its host.* key, else from the target row, but
    never a field its own kind cannot have (a static host build has no loader or libraries).
    """
    def get(key):
        if prefix and prefix + key in row:
            return row[prefix + key]
        return row.get(key)
    kind = get('kind')
    want = {'kind': kind, 'loader': get('loader'), 'needed': get('needed'),
            'glibc': get('glibc'), 'require': get('require')}
    if prefix:
        if kind != 'pie' and prefix + 'loader' not in row:
            want['loader'] = None
        if kind in ('static', 'static-pie'):
            for key in ('needed', 'glibc'):
                if prefix + key not in row:
                    want[key] = None
    return want


def check_row(row):
    name = row['name']
    for key in ('recipe', 'built', 'path', 'lang', 'kind', 'require'):
        if key not in row:
            raise PolicyError(f'{name}: no "{key}"')
    if row['recipe'] not in RECIPES:
        raise PolicyError(f'{name}: recipe is one of {", ".join(RECIPES)}')
    if row['built'].startswith('/') or '..' in row['built'].split('/'):
        raise PolicyError(f'{name}: built is a path below the recipe\'s output folder')
    if not row['path'].startswith('/') or row['path'].rstrip('/').rsplit('/', 1)[-1] == '':
        raise PolicyError(f'{name}: path is the absolute path the image installs it at')
    if row['lang'] not in LANGS:
        raise PolicyError(f'{name}: lang is one of {", ".join(LANGS)}')
    host = [key for key in row if key.startswith('host.')]
    if host and 'host.reason' not in row:
        raise PolicyError(f'{name}: a host expectation needs host.reason')
    if host == ['host.reason']:
        raise PolicyError(f'{name}: host.reason without a host expectation')
    for prefix in ('', 'host.') if host else ('',):
        check_expectation(name, row, prefix)


def check_expectation(name, row, prefix):
    where = f'{name} ({"host build" if prefix else "target"})'
    want = expectation(row, prefix)
    kind = want['kind']
    if kind not in KINDS:
        raise PolicyError(f'{where}: kind is one of {", ".join(KINDS)}')
    if kind in ('static-pie', 'static') and 'reason' not in row and not prefix:
        raise PolicyError(f'{where}: a static file needs its reason')
    if kind == 'pie':
        if not want['loader'] or not want['loader'].startswith('/'):
            raise PolicyError(f'{where}: a dynamic executable needs its loader')
    elif want['loader']:
        raise PolicyError(f'{where}: only a dynamic executable has a loader')
    if kind in ('pie', 'shared'):
        if not want['needed']:
            raise PolicyError(f'{where}: a dynamic file needs "needed" (the libraries, or none)')
        needed = needed_set(want['needed'])
        if needed is None:
            raise PolicyError(f'{where}: needed is "none" or library names, each once')
        if 'libc.so.6' in needed:
            if not want['glibc'] or version_key(want['glibc']) is None:
                raise PolicyError(f'{where}: a file that needs libc.so.6 needs its glibc ceiling')
        elif want['glibc']:
            raise PolicyError(f'{where}: a glibc ceiling without libc.so.6')
    else:
        for key in ('needed', 'glibc'):
            if want[key]:
                raise PolicyError(f'{where}: a {kind} file has no "{key}"')
    words = want['require'].split()
    if words != ['none'] and (len(set(words)) != len(words)
                              or any(word not in REQUIRES for word in words)):
        raise PolicyError(f'{where}: require is "none" or of {", ".join(REQUIRES)}, each once')


def needed_set(text):
    words = text.split()
    if words == ['none']:
        return set()
    if len(set(words)) != len(words) or not all(SONAME.fullmatch(word) for word in words):
        return None
    return set(words)


# ------------------------------------------------------------------------------ ELF reader

class Elf:
    """A bounded reader of one x86-64 ELF file held in memory."""

    def __init__(self, data):
        self.data = data
        self.size = len(data)
        if self.size < 64:
            raise Refused('shorter than an ELF header')
        if data[:4] != b'\x7fELF':
            raise Refused('not an ELF file')
        if data[4] != 2 or data[5] != 1 or data[6] != 1:
            raise Refused('not a 64-bit little-endian ELF file of version 1')
        (self.type, machine, version, _entry, phoff, shoff, _flags, ehsize, phentsize,
         phnum, shentsize, shnum, shstrndx) = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)
        if machine != EM_X86_64 or version != 1:
            raise Refused('not an x86-64 file')
        if self.type not in (ET_EXEC, ET_DYN):
            raise Refused('neither an executable nor a shared object')
        if ehsize != 64:
            raise Refused('header size is not 64')
        if phnum == 0xFFFF or phnum > MAX_PHNUM:
            raise Refused(f'more than {MAX_PHNUM} program headers')
        if phnum == 0:
            raise Refused('no program header')
        if phentsize != 56:
            raise Refused('program header size is not 56')
        if shoff == 0:
            if shnum != 0:
                raise Refused('section headers without a table offset')
        elif shnum == 0:
            raise Refused('extended section numbering')
        if shnum > MAX_SHNUM:
            raise Refused(f'more than {MAX_SHNUM} section headers')
        if shnum and shentsize != 64:
            raise Refused('section header size is not 64')
        tables = [(0, 64, 'the ELF header'), self.span(phoff, phnum * 56, 'the program headers')]
        if shnum:
            tables.append(self.span(shoff, shnum * 64, 'the section headers'))
        overlapping(tables)
        self.segments = [struct.unpack_from('<IIQQQQQQ', data, phoff + 56 * i)
                         for i in range(phnum)]
        for p_type, _f, offset, _v, _p, filesz, memsz, _a in self.segments:
            self.span(offset, filesz, 'a segment')
            if p_type == PT_LOAD and filesz > memsz:
                raise Refused('a loaded segment is larger in the file than in memory')
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i)
                         for i in range(shnum)]
        if shnum:
            if shstrndx == 0xFFFF:
                raise Refused('extended section name index')
            if shstrndx >= shnum:
                raise Refused('section name table index beyond the table')
        spans = list(tables)
        for sh_name, sh_type, _fl, _addr, offset, size, _l, _i, _al, _es in self.sections:
            if sh_type != SHT_NOBITS and size:
                spans.append(self.span(offset, size, 'a section'))
        overlapping(spans)
        self.shstrndx = shstrndx if shnum else None
        # Section index 0 names no table: the sections then have no names.
        self.names = [self.section_name(s[0]) if self.shstrndx else '' for s in self.sections]

    def span(self, offset, size, what):
        if offset > self.size or size > self.size - offset:
            raise Refused(f'{what} lies beyond the end of the file')
        return (offset, offset + size, what)

    def u(self, fmt, offset, end):
        width = struct.calcsize(fmt)
        if offset < 0 or offset + width > end or end > self.size:
            raise Refused('a record lies beyond its table')
        return struct.unpack_from(fmt, self.data, offset)

    def cstring(self, offset, end):
        """A NUL-terminated string at offset, within end, of at most MAX_STRING bytes."""
        if offset < 0 or offset >= end or end > self.size:
            raise Refused('a string offset lies beyond its table')
        stop = self.data.find(b'\0', offset, min(end, offset + MAX_STRING + 1))
        if stop < 0:
            raise Refused('a string without its end')
        return self.data[offset:stop]

    def section_name(self, offset):
        _n, _t, _f, _a, base, size, _l, _i, _al, _e = self.sections[self.shstrndx]
        return self.cstring(base + offset, base + size).decode('ascii', 'replace')

    def section(self, name):
        for index, title in enumerate(self.names):
            if title == name:
                return self.sections[index]
        return None

    def section_bytes(self, header):
        if header[1] == SHT_NOBITS:
            return b''
        return self.data[header[4]:header[4] + header[5]]

    def of_type(self, p_type):
        return [s for s in self.segments if s[0] == p_type]

    def file_offset(self, vaddr, size):
        """The file offset of size bytes at vaddr, inside one loaded segment's file part."""
        for p_type, _f, offset, start, _p, filesz, _m, _a in self.segments:
            if p_type == PT_LOAD and start <= vaddr and vaddr - start <= filesz \
                    and size <= filesz - (vaddr - start):
                return offset + (vaddr - start)
        raise Refused('an address of the dynamic section is not in the file')

    # The dynamic section, through its segment.
    def dynamic(self):
        segments = self.of_type(PT_DYNAMIC)
        if not segments:
            return None
        if len(segments) > 1:
            raise Refused('more than one dynamic segment')
        _t, _f, offset, _v, _p, filesz, _m, _a = segments[0]
        entries = []
        end = offset + filesz
        for index in range(MAX_DYNAMIC + 1):
            if index == MAX_DYNAMIC:
                raise Refused(f'more than {MAX_DYNAMIC} dynamic entries')
            tag, value = self.u('<qQ', offset + 16 * index, end)
            if tag == DT_NULL:
                break
            entries.append((tag, value))
        return entries

    def interp(self):
        segments = self.of_type(PT_INTERP)
        if not segments:
            return None
        if len(segments) > 1:
            raise Refused('more than one interpreter')
        _t, _f, offset, _v, _p, filesz, _m, _a = segments[0]
        if filesz == 0 or filesz > MAX_STRING or self.data[offset + filesz - 1] != 0:
            raise Refused('a malformed interpreter name')
        name = self.data[offset:offset + filesz - 1]
        if b'\0' in name:
            raise Refused('a malformed interpreter name')
        return name.decode('ascii', 'replace')

    def notes(self):
        """(type, name, descriptor) of every note in a note or property segment."""
        found = []
        for p_type, _f, offset, _v, _p, filesz, _m, align in self.segments:
            if p_type not in (PT_NOTE, PT_GNU_PROPERTY):
                continue
            step = 8 if align == 8 else 4
            position, end = offset, offset + filesz
            while position < end:
                if len(found) >= MAX_NOTES:
                    raise Refused(f'more than {MAX_NOTES} notes')
                namesz, descsz, n_type = self.u('<III', position, end)
                # Offsets are aligned from the note's start (8 for property notes, 4 else).
                name_at = position + 12
                if namesz > end - name_at:
                    raise Refused('a note lies beyond its segment')
                desc_at = position + aligned(12 + namesz, step)
                if desc_at > end or descsz > end - desc_at:
                    raise Refused('a note lies beyond its segment')
                after = min(end, position + aligned(desc_at - position + descsz, step))
                name = self.data[name_at:name_at + namesz].rstrip(b'\0')
                found.append((n_type, name, self.data[desc_at:desc_at + descsz]))
                position = after
        return found

    def verneed(self, entries, strtab, strsz):
        """{library: [version names]} from the dynamic section's version needs."""
        table = dict(entries)
        if DT_VERNEED not in table:
            return None
        count = table.get(DT_VERNEEDNUM, 0)
        if count == 0 or count > MAX_VERNEED_FILES:
            raise Refused(f'version needs count is 0 or above {MAX_VERNEED_FILES}')
        position = self.file_offset(table[DT_VERNEED], 16)
        result = {}
        aux_total = 0
        for index in range(count):
            version, cnt, file_name, aux, nxt = self.u('<HHIII', position, self.size)
            if version != 1:
                raise Refused('a version need of an unknown version')
            library = self.cstring(strtab + file_name, strtab + strsz).decode('ascii', 'replace')
            names = result.setdefault(library, [])
            if aux < 16 or cnt == 0:
                raise Refused('a version need without its entries')
            at = position + aux
            for item in range(cnt):
                aux_total += 1
                if aux_total > MAX_VERNEED_AUX:
                    raise Refused(f'more than {MAX_VERNEED_AUX} version need entries')
                _hash, _flags, _other, name, anext = self.u('<IHHII', at, self.size)
                names.append(self.cstring(strtab + name, strtab + strsz).decode('ascii', 'replace'))
                if item + 1 < cnt:
                    if anext < 16:
                        raise Refused('a version need entry chain that does not move on')
                    at += anext
            if index + 1 < count:
                if nxt < 16:
                    raise Refused('a version need chain that does not move on')
                position += nxt
        return result

    def symbol_names(self):
        """Names of the symbols of the symbol tables, with whether each is defined."""
        names = {}
        total = 0
        for header in self.sections:
            _n, sh_type, _f, _a, offset, size, link, _i, _al, entsize = header
            if sh_type not in (SHT_SYMTAB, SHT_DYNSYM) or size == 0:
                continue
            if entsize != 24 or size % 24:
                raise Refused('a symbol table of the wrong entry size')
            total += size // 24
            if total > MAX_SYMBOLS:
                raise Refused(f'more than {MAX_SYMBOLS} symbols')
            if link >= len(self.sections) or self.sections[link][1] != SHT_STRTAB:
                raise Refused('a symbol table without its string table')
            str_off, str_size = self.sections[link][4], self.sections[link][5]
            for start in range(offset, offset + size, 24):
                st_name, _info, _other, shndx = struct.unpack_from('<IBBH', self.data, start)
                if st_name == 0:
                    continue
                name = self.cstring(str_off + st_name, str_off + str_size)
                names[name] = names.get(name, False) or shndx != 0
        return names


def aligned(value, step):
    return (value + step - 1) // step * step


def overlapping(spans):
    ordered = sorted(spans)
    for (start_a, end_a, what_a), (start_b, end_b, what_b) in zip(ordered, ordered[1:]):
        if start_b < end_a:
            raise Refused(f'{what_a} and {what_b} overlap')


def strings(blob):
    return [item for item in blob.split(b'\0') if item]


# ----------------------------------------------------------------------------------- rules

class Judge:
    def __init__(self, elf, want, forbid, describe=False):
        self.describe = describe
        self.elf = elf
        self.want = want
        self.forbid = forbid
        self.failed = []
        self.lines = []

    def rule(self, name, ok, detail):
        if self.describe:
            self.report(name, detail.split(' (policy:')[0])
            return
        self.lines.append(f'{name} {"ok" if ok else "FAILED"}: {detail}')
        if not ok:
            self.failed.append(name)

    def report(self, name, detail):
        self.lines.append(f'{name} (reported): {detail}')

    def run(self):
        elf, want = self.elf, self.want
        interp = elf.interp()
        entries = elf.dynamic()
        table = {}
        for tag, value in entries or ():
            table.setdefault(tag, []).append(value)
        flags_1 = table.get(DT_FLAGS_1, [0])[0]
        flags = table.get(DT_FLAGS, [0])[0]
        strtab = strsz = None
        if entries is not None and (DT_NEEDED in table or DT_RPATH in table
                                    or DT_RUNPATH in table or DT_VERNEED in table):
            if DT_STRTAB not in table or DT_STRSZ not in table:
                raise Refused('a dynamic section without its string table')
            strsz = table[DT_STRSZ][0]
            strtab = elf.file_offset(table[DT_STRTAB][0], strsz)

        def dynstr(value):
            return elf.cstring(strtab + value, strtab + strsz).decode('ascii', 'replace')

        # Kind: from the file type, the interpreter and the PIE flag.
        if elf.type == ET_EXEC:
            kind = 'static' if interp is None else 'fixed-address dynamic'
        elif interp is not None:
            kind = 'pie'
        elif flags_1 & DF_1_PIE:
            kind = 'static-pie'
        else:
            kind = 'shared'
        self.rule('kind', kind == want['kind'], f'{kind} (policy: {want["kind"]})')
        expected_loader = want['loader']
        self.rule('loader', interp == expected_loader,
                  f'{interp or "none"} (policy: {expected_loader or "none"})')
        needed = {dynstr(v) for v in table.get(DT_NEEDED, [])}
        if len(needed) != len(table.get(DT_NEEDED, [])):
            raise Refused('a library needed twice')
        policy_needed = needed_set(want['needed']) if want['needed'] else set()
        self.rule('needed', needed == policy_needed,
                  f'{" ".join(sorted(needed)) or "none"} '
                  f'(policy: {" ".join(sorted(policy_needed)) or "none"})')
        paths = [dynstr(v) for v in table.get(DT_RPATH, []) + table.get(DT_RUNPATH, [])]
        self.rule('runpath', not paths, 'none' if not paths else 'run path ' + ':'.join(paths))
        relro = bool(elf.of_type(PT_GNU_RELRO))
        self.rule('relro', relro, 'read-only after relocation segment' if relro else 'no RELRO segment')
        if entries is None:
            self.rule('bind-now', kind == 'static', 'no dynamic section: nothing is bound late'
                      if kind == 'static' else 'no dynamic section')
        else:
            now = bool(flags & DF_BIND_NOW or flags_1 & DF_1_NOW or DT_BIND_NOW in table)
            self.rule('bind-now', now, 'immediate binding' if now else 'lazy binding allowed')
        stacks = elf.of_type(PT_GNU_STACK)
        if not stacks:
            self.rule('stack', False, 'no stack segment: the stack is executable')
        else:
            executable = any(s[1] & PF_X for s in stacks)
            self.rule('stack', not executable,
                      'executable stack' if executable else 'stack not executable')
        wx = [s for s in elf.segments if s[0] == PT_LOAD and s[1] & PF_W and s[1] & PF_X]
        self.rule('wx', not wx, f'{len(wx)} writable and executable loaded segment(s)' if wx
                  else 'no loaded segment both writable and executable')
        notes = elf.notes()
        build_ids = [d for t, n, d in notes if t == NT_GNU_BUILD_ID and n == b'GNU']
        self.rule('build-id', len(build_ids) == 1 and len(build_ids[0]) >= 16,
                  build_ids[0].hex() if len(build_ids) == 1 else f'{len(build_ids)} build ids')
        self.glibc(entries, table, strtab, strsz, needed)
        features = self.x86_features(notes)
        cet = features & (X86_FEATURE_1_IBT | X86_FEATURE_1_SHSTK)
        marked = cet == X86_FEATURE_1_IBT | X86_FEATURE_1_SHSTK
        detail = {0: 'no IBT or shadow-stack marking', 1: 'IBT only', 2: 'shadow stack only',
                  3: 'IBT and shadow stack'}[cet]
        required = want['require'].split()
        if 'cet' in required:
            self.rule('cet', marked, detail)
        else:
            self.report('cet', detail)
        producers = self.producers()
        symbols = elf.symbol_names()
        self.protector(producers, symbols, 'stack-protector' in required)
        self.fortify(producers, symbols, 'fortify' in required)
        self.build_path()
        comment = elf.section('.comment')
        identities = strings(elf.section_bytes(comment)) if comment else []
        self.report('compiler', '; '.join(i.decode('ascii', 'replace') for i in identities[:8])
                    or 'none recorded')
        libc = re.search(rb'GNU C Library \(([^)\0]{1,80})\)', elf.data)
        if kind in ('static', 'static-pie'):
            self.report('static C library', libc.group(1).decode('ascii', 'replace')
                        if libc else 'none recorded')
        return kind

    def glibc(self, entries, table, strtab, strsz, needed):
        versions = self.elf.verneed(entries, strtab, strsz) if entries is not None else None
        names = sorted({n for v in (versions or {}).values() for n in v})
        glibc = [n[6:] for n in names if n.startswith('GLIBC_')]
        private = ['GLIBC_' + v for v in glibc if version_key(v) is None]
        released = [v for v in glibc if version_key(v) is not None]
        highest = max(released, key=version_key) if released else None
        keys = bool(released)
        ceiling = self.want['glibc']
        if ceiling is None:
            self.report('glibc', f'highest GLIBC_{highest}' if highest else 'no C library version needed')
            return
        if not keys:
            self.rule('glibc', 'libc.so.6' not in needed, 'libc.so.6 needed without version needs'
                      if 'libc.so.6' in needed else 'no C library version needed')
        elif private:
            self.rule('glibc', False, 'needs ' + ' '.join(private))
        else:
            self.rule('glibc', version_key(highest) <= version_key(ceiling),
                      f'highest GLIBC_{highest} (policy: at most GLIBC_{ceiling})')

    def x86_features(self, notes):
        features = 0
        for n_type, name, desc in notes:
            if n_type != NT_GNU_PROPERTY_TYPE_0 or name != b'GNU':
                continue
            position = 0
            while position + 8 <= len(desc):
                pr_type, size = struct.unpack_from('<II', desc, position)
                data_at = position + 8
                if size > len(desc) - data_at:
                    raise Refused('a property lies beyond its note')
                if pr_type == GNU_PROPERTY_X86_FEATURE_1_AND:
                    if size != 4:
                        raise Refused('a feature property of the wrong size')
                    features |= struct.unpack_from('<I', desc, data_at)[0]
                position = data_at + aligned(size, 8)
        return features

    def producers(self):
        """The GCC C compile records (DW_AT_producer strings) of the debug string table."""
        section = self.elf.section('.debug_str')
        if section is None or section[2] & SHF_COMPRESSED:
            return []
        return [s.decode('ascii', 'replace') for s in strings(self.elf.section_bytes(section))
                if re.match(rb'GNU C(\d\d| )', s)]

    def protector(self, producers, symbols, required):
        def setting(record):
            found = re.findall(r' -f(no-)?stack-protector(-strong|-all|-explicit)?(?= |$)', record)
            return ('no' if found[-1][0] else found[-1][1]) if found else None
        missing = [p for p in producers if setting(p) not in ('-strong', '-all')]
        detail = (f'{len(producers)} C compile record(s), {len(missing)} without '
                  f'-fstack-protector-strong; __stack_chk_fail '
                  f'{"present" if b"__stack_chk_fail" in symbols else "absent"}')
        if required:
            self.rule('stack-protector', bool(producers) and not missing, detail)
        else:
            self.report('stack-protector', detail)

    def fortify(self, producers, symbols, required):
        def level(record):
            settings = re.findall(r' -(D ?_FORTIFY_SOURCE=(\d)|U ?_FORTIFY_SOURCE)(?= |$)', record)
            if not settings:
                return None
            return settings[-1][1] or 'undefined'
        stated = [level(p) for p in producers if level(p) is not None]
        below = [lv for lv in stated if lv != '3']
        # The checked functions our own compile units call, as their debug information names
        # them (the C library's archive carries none); GCC 14 records no level, GCC 15 does.
        section = self.elf.section('.debug_str')
        named = set()
        if section is not None and not section[2] & SHF_COMPRESSED:
            named = {n for n in re.findall(rb'__(?:builtin___)?\w+?_chk(?=\0)',
                                           self.elf.section_bytes(section))
                     if not n.startswith(b'__stack_chk')}
        checked = sorted(n for n in symbols if re.fullmatch(rb'__\w+_chk', n)
                         and n != b'__stack_chk_fail')
        detail = (f'{len(producers)} C compile record(s): {len(stated)} state a level, '
                  f'{len(below)} of them not 3; {len(named)} checked call(s) named by the '
                  f'debug information; {len(checked)} checked function symbol(s)')
        shown = '3' in stated or bool(named)
        if required:
            self.rule('fortify', bool(producers) and not below and shown, detail)
        else:
            self.report('fortify', detail)

    def build_path(self):
        data = self.elf.data
        compressed = [self.elf.names[i] for i, s in enumerate(self.elf.sections)
                      if s[2] & SHF_COMPRESSED]
        if compressed:
            self.rule('build-path', False, 'compressed section(s) cannot be read for paths: '
                      + ' '.join(compressed[:4]))
            return
        found = []
        for prefix in FORBIDDEN + tuple(self.forbid):
            start = data.find(prefix)
            while start >= 0 and len(found) < 4:
                after = data[start + len(prefix):start + len(prefix) + 1]
                # A path starts where no file-name character or folder separator stands
                # before it (/dev/way is not /way).
                if start and (data[start - 1:start] not in PATH_END or data[start - 1] == 0x2F):
                    start = data.find(prefix, start + 1)
                    continue
                home = prefix == b'/home/' and data.startswith(ALLOWED_HOME, start) and \
                    data[start + len(ALLOWED_HOME):start + len(ALLOWED_HOME) + 1] in PATH_END
                if not home and (prefix.endswith(b'/') or after in PATH_END):
                    found.append(prefix.decode('ascii', 'replace'))
                    break
                start = data.find(prefix, start + 1)
        self.rule('build-path', not found, 'no path of the build machine' if not found
                  else 'holds ' + ' '.join(found))


# ------------------------------------------------------------------------------------ main

def core_limit():
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
        return resource.getrlimit(resource.RLIMIT_CORE) == (1, 1)
    except (ValueError, OSError):
        return False


def read_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(f'cannot be opened ({error.strerror})') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused('not a regular file')
        if info.st_size > MAX_FILE:
            raise Refused(f'larger than {MAX_FILE} bytes')
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(1 << 20, MAX_FILE + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_FILE:
                raise Refused(f'larger than {MAX_FILE} bytes')
        return b''.join(chunks)
    finally:
        os.close(fd)


def describe(path):
    if not core_limit():
        print('linkpolicy: the core limit of 1 byte could not be set: nothing is read',
              file=sys.stderr)
        return 3
    want = {'kind': None, 'loader': None, 'needed': None, 'glibc': None, 'require': ''}
    try:
        judge = Judge(Elf(read_file(path)), want, [], describe=True)
        judge.run()
    except Refused as error:
        print(f'linkpolicy: REFUSED: {error}')
        return 3
    for line in judge.lines:
        print(f'linkpolicy: {line}')
    return 0


def main(argv):
    parser = argparse.ArgumentParser(prog='linkpolicy.py', add_help=True)
    parser.add_argument('--policy', default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', 'image', 'programs.policy'))
    parser.add_argument('--expect', choices=('target', 'host'), default='target')
    parser.add_argument('--forbid', action='append', default=[])
    parser.add_argument('--rows', action='store_true')
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--describe', metavar='FILE')
    parser.add_argument('program', nargs='?')
    parser.add_argument('file', nargs='?')
    args = parser.parse_args(argv)
    if args.describe:
        return describe(args.describe)
    try:
        with open(args.policy, encoding='utf-8') as handle:
            rows = parse_policy(handle.read(1 << 20))
    except (OSError, UnicodeDecodeError) as error:
        print(f'linkpolicy: the policy cannot be read: {error}', file=sys.stderr)
        return 2
    except PolicyError as error:
        print(f'linkpolicy: policy {args.policy}: {error}', file=sys.stderr)
        return 2
    if args.check:
        print(f'linkpolicy: policy holds {len(rows)} rows')
        return 0
    if args.rows:
        for row in rows.values():
            print(f'{row["name"]}\t{row["recipe"]}\t{row["built"]}')
        return 0
    if not args.program or not args.file:
        parser.error('PROGRAM and FILE are needed')
    row = rows.get(args.program)
    if row is None:
        print(f'linkpolicy: no row for {args.program}', file=sys.stderr)
        return 2
    forbid = []
    for prefix in args.forbid:
        if not prefix.startswith('/') or len(prefix) < 2:
            parser.error('--forbid takes an absolute path')
        forbid.append(prefix.rstrip('/').encode())
    host = args.expect == 'host' and any(k.startswith('host.') for k in row)
    against = (f'the host expectation (temporary: {row["host.reason"]})' if host
               else 'the target row')
    if not core_limit():
        print('linkpolicy: the core limit of 1 byte could not be set: nothing is read',
              file=sys.stderr)
        return 3
    try:
        elf = Elf(read_file(args.file))
        judge = Judge(elf, expectation(row, 'host.' if host else ''), forbid)
        judge.run()
    except Refused as error:
        print(f'linkpolicy: REFUSED {args.program}: {error}')
        return 3
    for line in judge.lines:
        print(f'linkpolicy: {args.program}: {line}')
    if judge.failed:
        print(f'linkpolicy: FAIL {args.program} against {against}: {" ".join(judge.failed)}')
        return 1
    print(f'linkpolicy: PASS {args.program} against {against}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
