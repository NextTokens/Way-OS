#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge one built ELF file against its row of the linkage policy (image/programs.policy).

  linkpolicy.py [--policy FILE] [--expect target|host] [--forbid PREFIX ...] PROGRAM FILE
  linkpolicy.py [--policy FILE] --rows      every row: name, recipe, built path (tab-separated)
  linkpolicy.py [--policy FILE] --check     the policy file alone
  linkpolicy.py --describe FILE             what the file shows, judged against no row
  (--shape FILE: the shape list, default tools/linkpolicy.shape)

What it is for. It catches mistakes of this project's own recipes (a program built without a
protection, linked the wrong way, against a library the policy does not name, with a build
path in it) in files made by the toolchains the policy names. It is not a proof against a
file crafted to deceive it: whoever can craft such a file inside the builder can put any code
into it, and no reading of headers would notice. What an image's trust rests on is the
builder: packages pinned by the digests of signed indexes, the recorded network path, two
independent builds compared byte for byte. What the check does hold to on any bytes: it is
bounded, it never prints a line the file wrote, and a file it cannot read as stated is
refused with one line that says why.

Default deny on shape: the program-header kinds, dynamic tags, notes and x86 properties a file
may hold, and how often, are the tracked list tools/linkpolicy.shape (what the named
toolchains emit for the kinds of file the policy has). Anything else refuses the file by name.

The file may come out of a guest's image, so it is the other side's word. It is read by this
program alone (no tool is run on it), within fixed bounds, and every offset and count in it
is checked before it is used: a malformed file is refused with one line that says why, never
followed. The process sets its core limit to exactly 1 byte, soft and hard, before it reads a
byte, and reads nothing when it cannot.

What each rule proves, and what it only finds evidence of, is in docs/interfaces/way-linkpolicy.md.

Fortify, by compiler. GCC 14 (Debian's): from each C unit's macro table (-g3): level 3 as the
command line's last word on _FORTIFY_SOURCE, __OPTIMIZE__ defined above 0 (without it glibc
fortifies nothing), and no later definition or removal of _FORTIFY_SOURCE by a source or
header, and no later definition or removal of __OPTIMIZE__; only the object-like macros count
(a function-like definition of either fails); a unit without a macro table fails. Not covered: a
command line that itself claims the compiler's built-in (-D__OPTIMIZE__=1 at -O0) is taken at its
word. GCC 15: from the producer record's -D and -U
options; that record shows neither the optimisation level nor a source that touches
_FORTIFY_SOURCE: two limits of the GCC 15 path, left as they are while that path is in use.

Nothing taken from the file reaches the output as it is: a name a rule compares (the
interpreter, a library, a run path, a version, a section name) must be printable ASCII or the
file is refused, and what is only reported (the compiler's record, the C library's name) is
made printable and cut. Every line this program prints begins with its own words, and every
detail is cut at a fixed length, so no file can forge a verdict line.

Exit status: 0 the file holds its row; 1 it does not (each failed rule named); 2 usage or a
policy file that is not well formed; 3 the file was refused (malformed or out of bounds); 4 every
rule it could judge holds, and a required rule could not be judged on the compiler the file
records (named on the last line, never counted as held).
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
SHOWN = 160            # bytes of one reported string
MAX_LINE = 1024        # characters of one printed line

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
PAGE, PAGE_MASK = 0x1000, 0xFFF
NT_GNU_BUILD_ID, NT_GNU_PROPERTY_TYPE_0 = 3, 5
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
X86_FEATURE_1_IBT, X86_FEATURE_1_SHSTK = 1, 2

KINDS = ('pie', 'static-pie', 'static', 'shared')
LANGS = ('c', 'rust')
REQUIRES = ('cet', 'stack-protector', 'stack-clash', 'fortify')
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


# ---------------------------------------------------------------------------- shape list

SHAPE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'linkpolicy.shape')
SEEN = {'host', 'debian', 'rule'}
# Names for messages about kinds the list does not hold (and for those it does).
KNOWN_TAGS = {0xE: 'DT_SONAME', 0x10: 'DT_SYMBOLIC', 0x16: 'DT_TEXTREL', 0x18: 'DT_BIND_NOW',
              0x23: 'DT_RELRSZ', 0x24: 'DT_RELR', 0x25: 'DT_RELRENT', 0x6FFFFEFB: 'DT_DEPAUDIT',
              0x6FFFFEFC: 'DT_AUDIT', 0x7FFFFFFD: 'DT_AUXILIARY', 0x7FFFFFFF: 'DT_FILTER',
              0x6FFFFFFC: 'DT_VERDEF', 0x6FFFFFFD: 'DT_VERDEFNUM'}
KNOWN_SEGMENTS = {0x0: 'PT_NULL', 0x5: 'PT_SHLIB', 0x6474E554: 'PT_GNU_SFRAME'}


class Shape:
    """The tracked list of what a file may hold (tools/linkpolicy.shape), strictly parsed."""

    def __init__(self, text):
        self.segments, self.tags, self.notes, self.properties = {}, {}, {}, {}
        names = set()
        for number, raw in enumerate(text.split('\n'), 1):
            line = raw.strip()
            if not line or line.startswith('#'):
                continue
            words = line.split()
            where = f'shape list line {number}'
            kind = words[0]
            width = {'segment': 4, 'tag': 4, 'note': 5, 'property': 5}.get(kind)
            if width is None or len(words) < width + 1:
                raise PolicyError(f'{where}: not a segment, tag, note or property line')
            seen = words[width:]
            if not set(seen) <= SEEN or len(set(seen)) != len(seen):
                raise PolicyError(f'{where}: "seen" is of {", ".join(sorted(SEEN))}, each once')
            try:
                if kind in ('segment', 'tag'):
                    name, value, most = words[1], int(words[2], 16), int(words[3])
                    key = value
                    table = self.segments if kind == 'segment' else self.tags
                elif kind == 'note':
                    name = f'{words[2]} note {words[3]} in {words[1]}'
                    segment = {'PT_NOTE': PT_NOTE, 'PT_GNU_PROPERTY': PT_GNU_PROPERTY}[words[1]]
                    key = (segment, words[2].encode(), int(words[3], 16))
                    most = int(words[4])
                    table = self.notes
                else:
                    name, key, size, most = words[1], int(words[2], 16), int(words[3]), int(words[4])
                    table = self.properties
            except (ValueError, KeyError):
                raise PolicyError(f'{where}: a value that is not a number or a segment') from None
            if most < 1 or key in table or name in names:
                raise PolicyError(f'{where}: a count below 1, or an entry given twice')
            names.add(name)
            table[key] = (name, most) if kind != 'property' else (name, size, most)

    def segment_name(self, value):
        return self.segments.get(value, (KNOWN_SEGMENTS.get(value, f'{value:#x}'),))[0]

    def tag_name(self, value):
        return self.tags.get(value, (KNOWN_TAGS.get(value, f'{value:#x}'),))[0]


def load_shape(path):
    with open(path, encoding='utf-8') as handle:
        return Shape(handle.read(1 << 20))


# ------------------------------------------------------------------------------ ELF reader

def plain(raw, what):
    """A name a rule compares: printable ASCII only, or the file is refused."""
    if any(b < 0x20 or b > 0x7E for b in raw):
        raise Refused(f'{what} holds a byte that is not printable ASCII')
    return raw.decode('ascii')


def shown(raw, limit=SHOWN):
    """A string that is only reported: printable ASCII, every other byte as '?', cut."""
    text = ''.join(chr(b) if 0x20 <= b <= 0x7E else '?' for b in raw[:limit])
    return text + (f'...({len(raw)} bytes)' if len(raw) > limit else '')


class Elf:
    """A bounded reader of one x86-64 ELF file held in memory.

    Where the format lets a file state a single-valued thing twice (a dynamic tag the loader
    keeps one of, a section name, a property note, a segment the loader reads once), the file
    is refused: the reader never picks one where the loader might pick the other.
    """

    def __init__(self, data, shape):
        self.data = data
        self.shape = shape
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
        # Default deny: every program-header kind on the shape list, no more often than it says.
        counts = {}
        for segment in self.segments:
            counts[segment[0]] = counts.get(segment[0], 0) + 1
        for p_type, count in counts.items():
            if p_type not in shape.segments:
                raise Refused(f'a program header of kind {shape.segment_name(p_type)} is not on '
                              'the shape list')
            if count > shape.segments[p_type][1]:
                raise Refused(f'{shape.segment_name(p_type)} occurs {count} times; the shape '
                              f'list allows {shape.segments[p_type][1]}')
        # Loaded segments ascend in memory and share no page: one address, one mapping.
        loads = [s for s in self.segments if s[0] == PT_LOAD]
        for earlier, later in zip(loads, loads[1:]):
            if later[3] & ~PAGE_MASK < -(-(earlier[3] + earlier[6]) // PAGE) * PAGE:
                raise Refused('two loaded segments overlap in memory (or are not in ascending '
                              'order)')
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i)
                         for i in range(shnum)]
        if shnum:
            if shstrndx == 0xFFFF:
                raise Refused('extended section name index')
            if shstrndx >= shnum:
                raise Refused('section name table index beyond the table')
            if shstrndx and self.sections[shstrndx][1] != SHT_STRTAB:
                raise Refused('the section name table is not a string table')
        spans = list(tables)
        for _n, sh_type, _fl, _addr, offset, size, _l, _i, _al, _es in self.sections:
            if sh_type != SHT_NOBITS and size:
                spans.append(self.span(offset, size, 'a section'))
        overlapping(spans)
        self.shstrndx = shstrndx if shnum else None
        # Section index 0 names no table: the sections then have no names.
        self.names = [self.section_name(s[0]) if self.shstrndx else '' for s in self.sections]
        self.counted_notes = []
        seen = set()
        for name in self.names:
            if name and name in seen:
                raise Refused('two sections of one name')
            seen.add(name)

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
        return plain(self.cstring(base + offset, base + size), 'a section name')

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

    def mapped(self, segment, what):
        """A segment the loader reads from memory must lie, at the same place, in a loaded
        segment's file bytes: the loader then reads what this reader reads."""
        _t, _f, offset, vaddr, _p, filesz, _m, _a = segment
        for p_type, _lf, l_offset, l_vaddr, _lp, l_filesz, _lm, _la in self.segments:
            if p_type == PT_LOAD and l_offset <= offset and \
                    filesz <= l_filesz - (offset - l_offset) and \
                    vaddr - l_vaddr == offset - l_offset:
                return
        raise Refused(f'the {what} segment is not where a loaded segment maps it')

    def file_offset(self, vaddr, size):
        """(file offset, end of that loaded segment's file bytes) of size bytes at vaddr."""
        for p_type, _f, offset, start, _p, filesz, _m, _a in self.segments:
            if p_type == PT_LOAD and start <= vaddr and vaddr - start <= filesz \
                    and size <= filesz - (vaddr - start):
                return offset + (vaddr - start), offset + filesz
        raise Refused('an address of the dynamic section is not in the file')

    # The dynamic section, through its segment.
    def dynamic(self):
        """(entries, table): every entry up to the first DT_NULL, and the tags by value.
        A tag the loader keeps one value of, given twice, refuses the file."""
        segments = self.of_type(PT_DYNAMIC)
        if not segments:
            return None, {}
        self.mapped(segments[0], 'dynamic')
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
        table = {}
        for tag, value in entries:
            table.setdefault(tag, []).append(value)
        # Default deny: every tag on the shape list, no more often than it says (a tag the
        # loader reads once is listed once; one that loads an object, other than DT_NEEDED,
        # is not listed at all).
        for tag, values in table.items():
            if tag not in self.shape.tags:
                raise Refused(f'the dynamic tag {self.shape.tag_name(tag)} is not on the shape list')
            if len(values) > self.shape.tags[tag][1]:
                raise Refused(f'{self.shape.tag_name(tag)} occurs {len(values)} times; the shape '
                              f'list allows {self.shape.tags[tag][1]}')
        return entries, table

    def interp(self):
        segments = self.of_type(PT_INTERP)
        if not segments:
            return None
        _t, _f, offset, _v, _p, filesz, _m, _a = segments[0]
        if filesz == 0 or filesz > MAX_STRING or self.data[offset + filesz - 1] != 0:
            raise Refused('a malformed interpreter name')
        name = self.data[offset:offset + filesz - 1]
        if b'\0' in name:
            raise Refused('a malformed interpreter name')
        return plain(name, 'the interpreter name')

    def notes(self, p_type):
        """(type, owner, descriptor) of every note in the segments of one type. A note counts
        only as the format writes it: its exact name size, a name ending in its one NUL, zero
        padding, and the notes filling their segment exactly. Every note's owner and type
        must be on the shape list, no more often than it says."""
        found = []
        for segment in self.of_type(p_type):
            self.mapped(segment, 'note' if p_type == PT_NOTE else 'property')
            _t, _f, offset, _v, _p, filesz, _m, align = segment
            step = 8 if align == 8 else 4
            position, end = offset, offset + filesz
            while position < end:
                if len(self.counted_notes) >= MAX_NOTES:
                    raise Refused(f'more than {MAX_NOTES} notes')
                namesz, descsz, n_type = self.u('<III', position, end)
                # Offsets are aligned from the note's start (8 for property notes, 4 else).
                name_at = position + 12
                if namesz > end - name_at:
                    raise Refused('a note lies beyond its segment')
                desc_at = position + aligned(12 + namesz, step)
                if desc_at > end or descsz > end - desc_at:
                    raise Refused('a note lies beyond its segment')
                after = position + aligned(desc_at - position + descsz, step)
                if after > end:
                    raise Refused('a note lies beyond its segment')
                name = self.data[name_at:name_at + namesz]
                if namesz == 0 or name[-1] != 0 or b'\0' in name[:-1]:
                    raise Refused('a note whose name is not one NUL-terminated string of its '
                                  'stated size')
                if self.data[name_at + namesz:desc_at].strip(b'\0') or \
                        self.data[desc_at + descsz:after].strip(b'\0'):
                    raise Refused('a note with padding that is not zero')
                owner = name[:-1]
                key = (p_type, owner, n_type)
                if key not in self.shape.notes:
                    raise Refused(f'a note of type {n_type:#x} owned by {shown(owner, 16)!r} in '
                                  f'{self.shape.segment_name(p_type)} is not on the shape list')
                self.counted_notes.append(key)
                if self.counted_notes.count(key) > self.shape.notes[key][1]:
                    raise Refused(f'{self.shape.notes[key][0]} occurs more often than the shape '
                                  'list allows')
                found.append((n_type, owner, self.data[desc_at:desc_at + descsz]))
                position = after
        return found

    def build_ids(self):
        """GNU build ids, from note segments only (where the build id is read from)."""
        return [d for t, n, d in self.notes(PT_NOTE) if t == NT_GNU_BUILD_ID and n == b'GNU']

    def x86_features(self):
        """The x86 feature property, from the property segment alone (the one place the
        kernel and the loader read it from). Every property must be on the shape list, of its
        stated size, no more often than it says, with zero padding, filling its note."""
        notes = [d for t, n, d in self.notes(PT_GNU_PROPERTY)
                 if t == NT_GNU_PROPERTY_TYPE_0 and n == b'GNU']
        features = None
        for desc in notes:
            position, types = 0, []
            while position < len(desc):
                if position + 8 > len(desc):
                    raise Refused('a property lies beyond its note')
                pr_type, size = struct.unpack_from('<II', desc, position)
                data_at = position + 8
                following = data_at + aligned(size, 8)
                if size > len(desc) - data_at or following > len(desc):
                    raise Refused('a property lies beyond its note')
                if pr_type not in self.shape.properties:
                    raise Refused(f'a property of type {pr_type:#x} is not on the shape list')
                name, listed_size, most = self.shape.properties[pr_type]
                types.append(pr_type)
                if size != listed_size or types.count(pr_type) > most:
                    raise Refused(f'{name} of another size, or more often than the shape list '
                                  'allows')
                if desc[data_at + size:following].strip(b'\0'):
                    raise Refused('a property with padding that is not zero')
                if pr_type == GNU_PROPERTY_X86_FEATURE_1_AND:
                    features = struct.unpack_from('<I', desc, data_at)[0]
                position = following
        return features or 0

    def verneed(self, table, strtab, strsz):
        """{library: [version names]} from the dynamic section's version needs, every record
        read inside the loaded segment that holds the first."""
        if DT_VERNEED not in table:
            return None
        count = table.get(DT_VERNEEDNUM, [0])[0]
        if count == 0 or count > MAX_VERNEED_FILES:
            raise Refused(f'version needs count is 0 or above {MAX_VERNEED_FILES}')
        position, end = self.file_offset(table[DT_VERNEED][0], 16)
        start = position
        result = {}
        aux_total = 0
        for index in range(count):
            version, cnt, file_name, aux, nxt = self.u('<HHIII', position, end)
            if version != 1:
                raise Refused('a version need of an unknown version')
            library = plain(self.cstring(strtab + file_name, strtab + strsz), 'a library name')
            names = result.setdefault(library, [])
            if aux < 16 or cnt == 0:
                raise Refused('a version need without its entries')
            at = position + aux
            for item in range(cnt):
                aux_total += 1
                if aux_total > MAX_VERNEED_AUX:
                    raise Refused(f'more than {MAX_VERNEED_AUX} version need entries')
                if at < start:
                    raise Refused('a version need entry lies beyond its segment')
                _hash, _flags, _other, name, anext = self.u('<IHHII', at, end)
                names.append(plain(self.cstring(strtab + name, strtab + strsz), 'a version name'))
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

    # The compile units, from the debug information.
    def units(self):
        """(producer, language) of every compile unit of .debug_info, from its first entry.
        None when the debug information is compressed (it cannot be read)."""
        info = self.section('.debug_info')
        if info is None:
            return []
        needed = [info] + [s for s in (self.section(n) for n in DEBUG_SECTIONS) if s]
        if any(s[2] & SHF_COMPRESSED for s in needed):
            return None
        abbrev = self.section('.debug_abbrev')
        if abbrev is None:
            raise Refused('debug information without its abbreviations')
        dwarf = Dwarf(self, info, abbrev)
        return dwarf.units()


DEBUG_SECTIONS = ('.debug_abbrev', '.debug_str', '.debug_line_str')
# DWARF attribute forms, by how many bytes their value takes: a number, 'addr' (the unit's
# address size), 'off' (the unit's offset size), 'uleb', 'sleb', 'string', or a block kind.
FORMS = {
    0x01: 'addr', 0x03: 'block2', 0x04: 'block4', 0x05: 2, 0x06: 4, 0x07: 8, 0x08: 'string',
    0x09: 'block', 0x0A: 'block1', 0x0B: 1, 0x0C: 1, 0x0D: 'sleb', 0x0E: 'off', 0x0F: 'uleb',
    0x10: 'off', 0x11: 1, 0x12: 2, 0x13: 4, 0x14: 8, 0x15: 'uleb', 0x16: 'indirect',
    0x17: 'off', 0x18: 'block', 0x19: 0, 0x1A: 'uleb', 0x1B: 'uleb', 0x1C: 4, 0x1D: 'off',
    0x1E: 16, 0x1F: 'off', 0x20: 8, 0x21: 0, 0x22: 'uleb', 0x23: 'uleb', 0x24: 8, 0x25: 1,
    0x26: 2, 0x27: 3, 0x28: 4, 0x29: 1, 0x2A: 2, 0x2B: 3, 0x2C: 4,
    0x1F01: 'uleb', 0x1F02: 'uleb', 0x1F20: 'off', 0x1F21: 'off',
}
DW_AT_PRODUCER, DW_AT_LANGUAGE = 0x25, 0x13
DW_AT_MACROS, DW_AT_GNU_MACROS, DW_AT_NAME = 0x79, 0x2119, 0x03
# .debug_macro operations (DWARF 5 and the GNU extension it came from, version 4).
MACRO_DEFINE, MACRO_UNDEF, MACRO_START_FILE, MACRO_END_FILE = 0x01, 0x02, 0x03, 0x04
MACRO_DEFINE_STRP, MACRO_UNDEF_STRP, MACRO_IMPORT = 0x05, 0x06, 0x07
MACRO_DEFINE_STRX, MACRO_UNDEF_STRX = 0x0B, 0x0C
MAX_MACRO_OPS = 2_000_000
# The macros the fortify rule reads: after the command line, any definition or removal of
# either (object-like or function-like) fails the unit.
JUDGED_MACROS = ('_FORTIFY_SOURCE', '__OPTIMIZE__')
MAX_MACRO_STRING = 1 << 20      # an inline macro (op 0x01/0x02) is skipped to its end within this
DW_FORM_STRING, DW_FORM_STRP, DW_FORM_LINE_STRP, DW_FORM_IMPLICIT = 0x08, 0x0E, 0x1F, 0x21
DW_UT_COMPILE, DW_UT_PARTIAL = 1, 3
C_LANGUAGES = {0x01, 0x02, 0x0C, 0x1D, 0x2C, 0x3E}
MAX_UNITS = 200_000
MAX_ABBREVS = 100_000
MAX_ATTRIBUTES = 256


class Dwarf:
    """The first entry of each compile unit, read within the bounds of its sections."""

    def __init__(self, elf, info, abbrev):
        self.elf = elf
        self.info_at, self.info_end = info[4], info[4] + info[5]
        self.abbrev_at, self.abbrev_end = abbrev[4], abbrev[4] + abbrev[5]
        self.strings = {}
        for name, form in (('.debug_str', DW_FORM_STRP), ('.debug_line_str', DW_FORM_LINE_STRP)):
            section = elf.section(name)
            if section is not None:
                self.strings[form] = (section[4], section[4] + section[5])
        self.tables = {}
        self.read = 0

    def leb(self, position, end, signed=False):
        value, shift = 0, 0
        for count in range(10):
            if position >= end:
                raise Refused('a number of the debug information lies beyond its section')
            byte = self.elf.data[position]
            position += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                if signed and byte & 0x40:
                    value -= 1 << shift
                return value, position
        raise Refused('a number of the debug information is too long')

    def table(self, offset):
        """The abbreviations at one offset: {code: (tag, [(attribute, form, constant)])}."""
        if offset in self.tables:
            return self.tables[offset]
        position = self.abbrev_at + offset
        if offset < 0 or position >= self.abbrev_end:
            raise Refused('an abbreviation table lies beyond its section')
        entries = {}
        while True:
            if len(entries) > MAX_ABBREVS or self.read > MAX_ABBREVS * 4:
                raise Refused('too many abbreviations')
            self.read += 1
            code, position = self.leb(position, self.abbrev_end)
            if code == 0:
                break
            tag, position = self.leb(position, self.abbrev_end)
            if position >= self.abbrev_end:
                raise Refused('an abbreviation lies beyond its section')
            position += 1                                   # children
            attributes = []
            while True:
                if len(attributes) > MAX_ATTRIBUTES:
                    raise Refused('an abbreviation with too many attributes')
                attribute, position = self.leb(position, self.abbrev_end)
                form, position = self.leb(position, self.abbrev_end)
                if attribute == 0 and form == 0:
                    break
                constant = None
                if form == DW_FORM_IMPLICIT:
                    constant, position = self.leb(position, self.abbrev_end, signed=True)
                attributes.append((attribute, form, constant))
            if code in entries:
                raise Refused('an abbreviation code given twice')
            entries[code] = (tag, attributes)
        if len(self.tables) > MAX_UNITS:
            raise Refused('too many abbreviation tables')
        self.tables[offset] = entries
        return entries

    def value(self, form, position, end, address_size, offset_size, depth=0):
        """(value, next position) of one attribute; strings and blocks as bytes."""
        kind = FORMS.get(form)
        if kind is None:
            raise Refused('an attribute form this reader does not know')
        data = self.elf.data
        if kind == 'indirect':
            if depth:
                raise Refused('an indirect form of an indirect form')
            form, position = self.leb(position, end)
            return self.value(form, position, end, address_size, offset_size, 1)
        if kind in ('uleb', 'sleb'):
            return self.leb(position, end, signed=kind == 'sleb')
        if kind == 'string':
            stop = data.find(b'\0', position, min(end, position + MAX_STRING + 1))
            if stop < 0:
                raise Refused('a string of the debug information without its end')
            return (form, data[position:stop]), stop + 1
        if kind.startswith('block') if isinstance(kind, str) else False:
            if kind == 'block':
                length, position = self.leb(position, end)
            else:
                width = {'block1': 1, 'block2': 2, 'block4': 4}[kind]
                if position + width > end:
                    raise Refused('a block of the debug information lies beyond its section')
                length = int.from_bytes(data[position:position + width], 'little')
                position += width
            if length > end - position:
                raise Refused('a block of the debug information lies beyond its section')
            return None, position + length
        width = {'addr': address_size, 'off': offset_size}.get(kind, kind)
        if position + width > end:
            raise Refused('a value of the debug information lies beyond its section')
        return int.from_bytes(data[position:position + width], 'little'), position + width

    def string(self, form, value):
        if isinstance(value, tuple):
            return value[1]
        if form not in self.strings:
            return None                                     # an indexed string: not read
        base, end = self.strings[form]
        return self.elf.cstring(base + value, end)

    def units(self):
        found = []
        position = self.info_at
        while position < self.info_end:
            if len(found) >= MAX_UNITS:
                raise Refused(f'more than {MAX_UNITS} compile units')
            length, = self.elf.u('<I', position, self.info_end)
            offset_size, header = 4, position + 4
            if length == 0xFFFFFFFF:
                length, = self.elf.u('<Q', header, self.info_end)
                offset_size, header = 8, header + 8
            elif length >= 0xFFFFFFF0:
                raise Refused('a compile unit of a reserved length')
            end = header + length
            if length < 4 or end > self.info_end:
                raise Refused('a compile unit lies beyond its section')
            version, = self.elf.u('<H', header, end)
            at = header + 2
            unit_type = DW_UT_COMPILE
            if version == 5:
                unit_type, address_size = self.elf.u('<BB', at, end)
                at += 2
                abbrev_offset = int.from_bytes(self.elf.data[at:at + offset_size], 'little')
                at += offset_size
                if unit_type in (2, 6):
                    at += 8 + offset_size                   # type units: signature, offset
                elif unit_type in (4, 5):
                    at += 8                                 # skeleton and split units: id
            elif version in (2, 3, 4):
                abbrev_offset = int.from_bytes(self.elf.data[at:at + offset_size], 'little')
                at += offset_size
                address_size, = self.elf.u('<B', at, end)
                at += 1
            else:
                raise Refused('a compile unit of a DWARF version this reader does not know')
            if at > end or address_size not in (4, 8):
                raise Refused('a compile unit header lies beyond its unit')
            if unit_type in (DW_UT_COMPILE, DW_UT_PARTIAL):
                found.append(self.first_entry(at, end, abbrev_offset, address_size, offset_size))
            position = end
        return found

    def first_entry(self, position, end, abbrev_offset, address_size, offset_size):
        code, position = self.leb(position, end)
        if code == 0:
            return Unit(None, None)
        entries = self.table(abbrev_offset)
        if code not in entries:
            raise Refused('a compile unit names an abbreviation that is not there')
        _tag, attributes = entries[code]
        producer = language = macros = name = None
        for attribute, form, constant in attributes:
            value, position = self.value(form, position, end, address_size, offset_size)
            if form == DW_FORM_IMPLICIT:
                value = constant
            if attribute == DW_AT_PRODUCER:
                producer = self.string(form, value) if value is not None else None
                if producer is None:
                    producer = b''                          # present, but not readable here
            elif attribute == DW_AT_LANGUAGE and isinstance(value, int):
                language = value
            elif attribute in (DW_AT_MACROS, DW_AT_GNU_MACROS) and isinstance(value, int):
                macros = value
            elif attribute == DW_AT_NAME and value is not None:
                name = self.string(form, value)
        unit = Unit(producer, language)
        unit.name = name
        if macros is not None:
            unit.command_line, unit.macro_later = self.command_line(macros)
        return unit

    def command_line(self, offset):
        """What one unit's .debug_macro table says about fortification, as
        (command_line, later): command_line holds the definitions and removals at line 0
        before the unit's first source file opens (the predefined and command-line macros, in
        a table the unit imports first), in order, as ('D'|'U', name, value); later holds
        every definition or removal of _FORTIFY_SOURCE after that, in the unit's own table or
        any table it imports (a source or header that touches it). GCC 14 records the -D and
        -U options there (with -g3) and not in its producer record."""
        found, later = [], []
        self.macro_walk(offset, 0, True, found, later)
        return found, later

    def macro_string(self, at):
        """A macro's text in .debug_str: whole when it ends within MAX_STRING bytes, else its
        name alone (a long definition: only the names this reader judges matter, and their
        values are short)."""
        if DW_FORM_STRP not in self.strings:
            raise Refused('a macro names a string, and there is no .debug_str')
        base, end = self.strings[DW_FORM_STRP]
        start = base + at
        if at < 0 or start >= end:
            raise Refused('a macro names a string beyond its section')
        stop = self.elf.data.find(b'\0', start, min(end, start + MAX_STRING + 1))
        if stop >= 0:
            return self.elf.data[start:stop]
        if self.elf.data.find(b'\0', start, end) < 0:
            raise Refused('a macro string without its end in .debug_str')
        prefix = self.elf.data[start:min(end, start + MAX_STRING)]
        name = re.match(rb'[A-Za-z_][A-Za-z0-9_]*', prefix)
        if name is None:
            raise Refused('a macro string without a name')
        return name.group(0) + b' ?'

    def macro_walk(self, offset, depth, command_phase, found, later):
        """Walks one macro table. Returns whether the command line is still being read when
        the table ends (no source file opened in it)."""
        if depth > 8:
            raise Refused('macro imports nested too deeply')
        if not command_phase:
            cached = self.macro_cache.get(offset) if hasattr(self, 'macro_cache') else None
            if cached is not None:
                later.extend(cached)
                return False
        section = self.elf.section('.debug_macro')
        if section is None:
            raise Refused('a compile unit names a macro table, and there is no .debug_macro')
        base, end = section[4], section[4] + section[5]
        position = base + offset
        if offset < 0 or position + 3 > end:
            raise Refused('a macro table lies beyond its section')
        version, flags = self.elf.u('<HB', position, end)
        position += 3
        if version not in (4, 5):
            raise Refused('a macro table of a version this reader does not know')
        offset_size = 8 if flags & 1 else 4
        if flags & 2:
            position += offset_size                         # the line table's offset
        if flags & 4:
            raise Refused('a macro table with its own operand forms')
        mine = []                                           # this table's later events
        ops = 0
        while True:
            if position >= end:
                raise Refused('a macro table without its end')
            ops += 1
            self.macro_ops = getattr(self, 'macro_ops', 0) + 1
            if self.macro_ops > MAX_MACRO_OPS:
                raise Refused('macro tables with too many operations')
            op = self.elf.data[position]
            position += 1
            if op == 0:
                break
            if op == MACRO_END_FILE:
                continue
            if op == MACRO_IMPORT:
                if position + offset_size > end:
                    raise Refused('a macro import lies beyond its section')
                target = int.from_bytes(self.elf.data[position:position + offset_size], 'little')
                position += offset_size
                # GCC puts the predefined and command-line macros into an imported table the
                # unit imports before its first source file; tables imported later are headers'.
                sub = []
                command_phase = self.macro_walk(target, depth + 1, command_phase,
                                                found if command_phase else [], sub)
                mine.extend(sub)
                continue
            line, position = self.leb(position, end)
            if op == MACRO_START_FILE:
                _file, position = self.leb(position, end)
                command_phase = False                       # the command line is over
                continue
            if op in (MACRO_DEFINE, MACRO_UNDEF):
                stop = self.elf.data.find(b'\0', position, min(end, position + MAX_MACRO_STRING + 1))
                if stop < 0:
                    raise Refused('a macro of the debug information without its end')
                text, position = self.elf.data[position:stop], stop + 1
            elif op in (MACRO_DEFINE_STRP, MACRO_UNDEF_STRP):
                if position + offset_size > end:
                    raise Refused('a macro operand lies beyond its section')
                at = int.from_bytes(self.elf.data[position:position + offset_size], 'little')
                position += offset_size
                text = self.macro_string(at)
            elif op in (MACRO_DEFINE_STRX, MACRO_UNDEF_STRX):
                _index, position = self.leb(position, end)
                raise Refused('a macro names an indexed string: not read')
            else:
                raise Refused('a macro operation this reader does not know')
            kind = 'D' if op in (MACRO_DEFINE, MACRO_DEFINE_STRP) else 'U'
            # The full name: a function-like definition keeps its parameter list
            # ("_FORTIFY_SOURCE(x)"), which is not the object-like macro glibc reads.
            name, _, rest = text.decode('ascii', 'replace').partition(' ')
            if command_phase and line == 0:
                found.append((kind, name, rest))
            elif name.split('(', 1)[0] in JUDGED_MACROS:
                mine.append((kind, name, rest, line))
        later.extend(mine)
        if not command_phase:
            if not hasattr(self, 'macro_cache'):
                self.macro_cache = {}
            self.macro_cache.setdefault(offset, mine)
        return command_phase


class Unit:
    """One compile unit: its producer record (bytes; b'' when present but not readable here;
    None when absent) and language code."""

    def __init__(self, producer, language):
        self.producer = producer
        self.language = language
        self.command_line = None                            # its macro table's command line
        self.name = None                                    # its DW_AT_name (the source)
        self.macro_later = []                    # later events on _FORTIFY_SOURCE or __OPTIMIZE__

    def optimised(self):
        """Whether the macro table's command line defines __OPTIMIZE__ above 0 (GCC
        predefines it at -Og, -O1, -Os, -O2, -O3, not at -O0): what glibc's headers require
        before they fortify anything (features.h: defined __OPTIMIZE__ && __OPTIMIZE__ > 0)."""
        value = None
        for kind, name, rest in self.command_line or ():
            if name == '__OPTIMIZE__':
                value = None if kind == 'U' else rest.strip()
            elif name.startswith('__OPTIMIZE__('):
                return False                                # function-like: not what glibc reads
        return value is not None and value.isdigit() and int(value) > 0

    def fortify_level(self):
        """From the macro table's command line: 'U' when _FORTIFY_SOURCE was last removed,
        its value when last defined, '' when the command line never names it, None when the
        unit carries no macro table."""
        if self.command_line is None:
            return None
        last = ''
        for kind, name, value in self.command_line:
            if name == '_FORTIFY_SOURCE':
                last = 'U' if kind == 'U' else (value.strip() or '1')
            elif name.startswith('_FORTIFY_SOURCE('):
                last = 'F'                                  # function-like: never a level
        return last

    def gcc_c(self):
        """Whether the unit is C compiled by GCC (its record names GNU C, not C++)."""
        return bool(self.producer) and re.match(rb'GNU C(\d\d)? \d', self.producer) is not None

    def c_language(self):
        return self.language in C_LANGUAGES

    def gcc_major(self):
        match = re.match(rb'GNU C(?:\d\d)? (\d+)\.', self.producer or b'')
        return int(match.group(1)) if match else None

    def last(self, pattern):
        found = re.findall(pattern, self.producer.decode('ascii', 'replace'))
        return found[-1] if found else None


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
        self.unjudged = []
        self.lines = []

    def line(self, text):
        self.lines.append(text if len(text) <= MAX_LINE else text[:MAX_LINE] + '...(cut)')

    def rule(self, name, ok, detail):
        if self.describe:
            self.report(name, detail.split(' (policy:')[0])
            return
        self.line(f'{name} {"ok" if ok else "FAILED"}: {detail}')
        if not ok:
            self.failed.append(name)

    def not_judged(self, name, detail):
        """A rule this compiler leaves nothing to judge by: it is said, never passed."""
        if self.describe:
            self.report(name, detail)
            return
        self.line(f'{name} NOT JUDGED on this compiler: {detail}')
        self.unjudged.append(name)

    def report(self, name, detail):
        self.line(f'{name} (reported): {detail}')

    def run(self):
        elf, want = self.elf, self.want
        interp = elf.interp()
        entries, table = elf.dynamic()
        flags_1 = table.get(DT_FLAGS_1, [0])[0]
        flags = table.get(DT_FLAGS, [0])[0]
        strtab = strsz = None
        if entries is not None and (DT_NEEDED in table or DT_RPATH in table
                                    or DT_RUNPATH in table or DT_VERNEED in table):
            if DT_STRTAB not in table or DT_STRSZ not in table:
                raise Refused('a dynamic section without its string table')
            strsz = table[DT_STRSZ][0]
            strtab, _end = elf.file_offset(table[DT_STRTAB][0], strsz)

        def dynstr(value, what):
            return plain(elf.cstring(strtab + value, strtab + strsz), what)

        # Kind: from the file type, the interpreter and the PIE flag.
        if elf.type == ET_EXEC:
            kind = 'static' if interp is None else 'fixed-address dynamic'
        elif interp is not None:
            kind = 'pie' if flags_1 & DF_1_PIE else 'shared object with an interpreter'
        elif flags_1 & DF_1_PIE:
            kind = 'static-pie'
        else:
            kind = 'shared'
        self.rule('kind', kind == want['kind'], f'{kind} (policy: {want["kind"]})')
        expected_loader = want['loader']
        self.rule('loader', interp == expected_loader,
                  f'{interp or "none"} (policy: {expected_loader or "none"})')
        needed = {dynstr(v, 'a library name') for v in table.get(DT_NEEDED, [])}
        if len(needed) != len(table.get(DT_NEEDED, [])):
            raise Refused('a library needed twice')
        policy_needed = needed_set(want['needed']) if want['needed'] else set()
        self.rule('needed', needed == policy_needed,
                  f'{" ".join(sorted(needed)) or "none"} '
                  f'(policy: {" ".join(sorted(policy_needed)) or "none"})')
        paths = [dynstr(v, 'a run path') for v in table.get(DT_RPATH, []) + table.get(DT_RUNPATH, [])]
        self.rule('runpath', not paths, 'none' if not paths else 'run path ' + ':'.join(paths))
        relros = elf.of_type(PT_GNU_RELRO)
        relro = bool(relros) and relros[0][6] > 0
        self.rule('relro', relro, 'read-only after relocation segment' if relro else
                  'an empty RELRO segment' if relros else 'no RELRO segment')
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
            executable = bool(stacks[0][1] & PF_X)
            self.rule('stack', not executable,
                      'executable stack' if executable else 'stack not executable')
        wx = [s for s in elf.segments if s[0] == PT_LOAD and s[1] & PF_W and s[1] & PF_X]
        self.rule('wx', not wx, f'{len(wx)} writable and executable loaded segment(s)' if wx
                  else 'no loaded segment both writable and executable')
        build_ids = elf.build_ids()
        self.rule('build-id', len(build_ids) == 1 and len(build_ids[0]) >= 16,
                  build_ids[0].hex()[:128] if build_ids else 'no build id')
        self.glibc(entries, table, strtab, strsz, needed)
        cet = elf.x86_features() & (X86_FEATURE_1_IBT | X86_FEATURE_1_SHSTK)
        marked = cet == X86_FEATURE_1_IBT | X86_FEATURE_1_SHSTK
        detail = {0: 'no IBT or shadow-stack marking', 1: 'IBT only', 2: 'shadow stack only',
                  3: 'IBT and shadow stack'}[cet]
        required = want['require'].split()
        if 'cet' in required:
            self.rule('cet', marked, detail)
        else:
            self.report('cet', detail)
        units = elf.units()
        symbols = elf.symbol_names()
        self.c_units(units, symbols, required)
        self.build_path()
        comment = elf.section('.comment')
        identities = strings(elf.section_bytes(comment)) if comment else []
        self.report('compiler', '; '.join(shown(i) for i in identities[:8]) or 'none recorded')
        libc = re.search(rb'GNU C Library \(([^)\0]{1,80})\)', elf.data)
        if kind in ('static', 'static-pie'):
            self.report('static C library', shown(libc.group(1)) if libc else 'none recorded')
        return kind

    def glibc(self, entries, table, strtab, strsz, needed):
        versions = self.elf.verneed(table, strtab, strsz) if entries is not None else None
        names = sorted({n for v in (versions or {}).values() for n in v})
        glibc = [n[6:] for n in names if n.startswith('GLIBC_')]
        private = ['GLIBC_' + v for v in glibc if version_key(v) is None]
        released = [v for v in glibc if version_key(v) is not None]
        highest = max(released, key=version_key) if released else None
        ceiling = self.want['glibc']
        if private:
            self.rule('glibc', False, 'needs ' + ' '.join(private[:16]))
        elif ceiling is None:
            self.rule('glibc', not names, f'needs {len(names)} version(s), among them '
                      f'{names[0]}, where the row needs no library version'
                      if names else 'no library version needed')
        elif not released:
            self.rule('glibc', 'libc.so.6' not in needed, 'libc.so.6 needed without version needs'
                      if 'libc.so.6' in needed else 'no C library version needed')
        else:
            self.rule('glibc', version_key(highest) <= version_key(ceiling),
                      f'highest GLIBC_{highest} (policy: at most GLIBC_{ceiling})')

    def c_units(self, units, symbols, required):
        """stack-protector, stack-clash and fortify, judged for every C unit compiled by GCC
        whose record the file carries."""
        if units is None:
            for name in ('stack-protector', 'stack-clash', 'fortify'):
                if name in required:
                    self.rule(name, False, 'the debug information is compressed: not readable')
                else:
                    self.report(name, 'the debug information is compressed: not readable')
            return
        gcc = [u for u in units if u.gcc_c()]
        unreadable = [u for u in units if u.c_language() and not u.gcc_c()]
        others = len(units) - len(gcc) - len(unreadable)
        base = (f'{len(gcc)} GCC C unit(s), {len(unreadable)} C unit(s) without a readable '
                f'GCC record, {others} unit(s) of other compilers or languages')

        def judge(name, outcome):
            bad = [u for u in gcc if outcome(u) == 'no']
            open_ = [u for u in gcc if outcome(u) == 'open']
            detail = f'{base}; {len(bad)} without it'
            if bad:
                names = sorted({(u.name or b'?').decode('utf-8', 'replace').rsplit('/', 1)[-1]
                                for u in bad})
                detail += ' (' + ', '.join(names[:8]) + (', ...' if len(names) > 8 else '') + ')'
            if name == 'fortify':
                detail += f', {len(open_)} that record no level'
            if name not in required:
                self.report(name, detail)
            elif not gcc or unreadable or bad:
                self.rule(name, False, detail)
            elif open_:
                self.not_judged(name, detail + ' (GCC before 15 writes no fortification level)')
            else:
                self.rule(name, True, detail)

        def protector(unit):
            last = unit.last(r' -f(no-)?stack-protector(-strong|-all|-explicit)?(?= |$)')
            return 'yes' if last and not last[0] and last[1] in ('-strong', '-all') else 'no'

        def clash(unit):
            last = unit.last(r' -f(no-)?stack-clash-protection(?= |$)')
            return 'yes' if last is not None and not last else 'no'

        def fortify(unit):
            # GCC 15 writes -D and -U into the producer record; GCC 14 does not, and its
            # evidence is the unit's macro table (-g3): the command line's last word on
            # _FORTIFY_SOURCE. A GCC 14 unit without a macro table carries no evidence: 'no'.
            last = unit.last(r' -(D|U) ?_FORTIFY_SOURCE(?:=(\d+))?(?= |$)')
            if last is None:
                major = unit.gcc_major()
                if major is None or major >= 15:
                    return 'no'
                # Level 3 on the command line (the object-like _FORTIFY_SOURCE), optimisation
                # (the object-like __OPTIMIZE__ above 0: without it glibc fortifies nothing),
                # and no later definition or removal of either by a source or header
                # (conservative: anywhere in the unit).
                level = unit.fortify_level()
                if level != '3' or not unit.optimised() or unit.macro_later:
                    return 'no'
                return 'yes'
            if last[0] == 'U':
                return 'no'
            return 'yes' if (last[1] or '1') == '3' else 'no'

        judge('stack-protector', protector)
        judge('stack-clash', clash)
        judge('fortify', fortify)
        section = self.elf.section('.debug_str')
        named = set()
        if section is not None and not section[2] & SHF_COMPRESSED:
            named = {n for n in re.findall(rb'(?:^|(?<=\0))__(?:builtin___)?\w+?_chk(?=\0)',
                                           self.elf.section_bytes(section))
                     if not n.startswith(b'__stack_chk')}
        checked = [n for n in symbols if re.fullmatch(rb'__\w+_chk', n) and n != b'__stack_chk_fail']
        self.report('checked calls', f'{len(named)} named by the debug information, '
                    f'{len(checked)} checked function symbol(s); __stack_chk_fail '
                    f'{"present" if b"__stack_chk_fail" in symbols else "absent"}')

    def build_path(self):
        data = self.elf.data
        compressed = [self.elf.names[i] for i, s in enumerate(self.elf.sections)
                      if s[2] & SHF_COMPRESSED]
        if compressed:
            self.rule('build-path', False, 'compressed section(s) cannot be read for paths: '
                      + ' '.join(shown(n.encode(), 40) for n in compressed[:4]))
            return
        found = []
        for prefix in FORBIDDEN + tuple(self.forbid):
            start = data.find(prefix)
            while start >= 0 and len(found) < 4:
                after = data[start + len(prefix):start + len(prefix) + 1]
                home = prefix == b'/home/' and data.startswith(ALLOWED_HOME, start) and \
                    data[start + len(ALLOWED_HOME):start + len(ALLOWED_HOME) + 1] in PATH_END
                if path_start(data, start) and not home and \
                        (prefix.endswith(b'/') or after in PATH_END):
                    found.append(prefix.decode('ascii', 'replace'))
                    break
                start = data.find(prefix, start + 1)
        self.rule('build-path', not found, 'no path of the build machine' if not found
                  else 'holds ' + ' '.join(found))


def path_start(data, start):
    """Whether an absolute path begins at start: not inside a longer path component (/dev/way
    holds no /way), but after a separator, a second slash (//home, file:///data), or a
    compiler option that takes a folder (-I/data, -L/home, -isystem/srv)."""
    if start == 0:
        return True
    before = data[start - 1]
    if not (chr(before).isalnum() and before < 128) and chr(before) not in '._':
        return True
    letters = start
    while letters > 0 and start - letters < 16 and chr(data[letters - 1]).isalpha() \
            and data[letters - 1] < 128:
        letters -= 1
    return letters > 0 and data[letters - 1] == 0x2D and \
        (letters == 1 or not (chr(data[letters - 2]).isalnum() and data[letters - 2] < 128))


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
    except OSError as error:
        raise Refused(f'cannot be read ({error.strerror})') from None
    finally:
        os.close(fd)


def describe(path, shape):
    if not core_limit():
        print('linkpolicy: the core limit of 1 byte could not be set: nothing is read',
              file=sys.stderr)
        return 3
    want = {'kind': None, 'loader': None, 'needed': None, 'glibc': None, 'require': ''}
    try:
        judge = Judge(Elf(read_file(path), shape), want, [], describe=True)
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
    parser.add_argument('--shape', default=SHAPE)
    args = parser.parse_args(argv)
    try:
        shape = load_shape(args.shape)
    except (OSError, UnicodeDecodeError) as error:
        print(f'linkpolicy: the shape list cannot be read: {error}', file=sys.stderr)
        return 2
    except PolicyError as error:
        print(f'linkpolicy: shape list {args.shape}: {error}', file=sys.stderr)
        return 2
    if args.describe:
        return describe(args.describe, shape)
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
        elf = Elf(read_file(args.file), shape)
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
    if judge.unjudged:
        print(f'linkpolicy: NOT JUDGED {args.program} against {against}: '
              f'{" ".join(judge.unjudged)} not judged on this compiler; every other rule holds')
        return 4
    print(f'linkpolicy: PASS {args.program} against {against}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
