#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of tools/linkpolicy.py: every rule has a file that fails it, every bound a file
that is refused, and the policy parser refuses each malformed policy.

  python3 -I tests/way-linkpolicy/cases.py SCRATCH

Files that fail a rule are built here with the selected tool root's compiler and the flag set
(services/compat/buildflags.sh), one property taken away each; files that must be refused are crafted
bytes. The cases run with a core limit of exactly 1 byte (soft and hard), and so does every
compiler and check they start. Each case prints one line "PASS <case>" or "FAIL <case>: why";
the last line counts the failures. Exit status: 0 when none failed.
"""
import os
import re
import resource
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Every program here is built with the selected tool root's compilers (tools/toolroot-bin first,
# as env.sh puts them), whoever runs this file and whatever PATH it is given.
os.environ['PATH'] = os.pathsep.join([str(ROOT / 'tools/toolroot-bin'), os.environ.get('PATH', '')])
CHECK = ROOT / 'tools' / 'linkpolicy.py'
FLAGS = ROOT / 'services' / 'compat' / 'buildflags.sh'
LOADER = '/lib64/ld-linux-x86-64.so.2'
results = []


def limit_core():
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))


def expect(name, ok, why=''):
    results.append(ok)
    print(f'PASS {name}' if ok else f'FAIL {name}: {why}')


def run(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, preexec_fn=limit_core, **kw)


def flags(name, *paths):
    return run(['sh', str(FLAGS), name, *paths], check=True).stdout.split()


def toolroot_binutil(name):
    """The selected tool root's binutils program <name> by path, and the environment that runs it
    with that root's library folder (tools/toolroot_select.py: WL_TOOLROOT, else
    local/toolroot-debian; the program and the folder each resolving physically inside the root),
    as tools/toolroot-bin/ar runs the tool root's binutils; never the machine's: a clean Debian
    machine has no binutils. A root without it, or one whose program or folder leads outside it,
    stops the cases here with that line."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import toolroot_select  # pylint: disable=import-outside-toplevel
    try:
        program = toolroot_select.program(f'usr/bin/x86_64-linux-gnu-{name}', name)
        folder = toolroot_select.library('usr/lib/x86_64-linux-gnu', 'library folder')
    except toolroot_select.Missing as error:
        raise SystemExit(f'way-linkpolicy cases: {error}') from None
    return program, {**os.environ, 'LD_LIBRARY_PATH': folder}


def start_files_marked():
    """Whether the selected compiler's C-library start files carry the IBT and shadow-stack
    note. The linker keeps the marking only when every input carries it, so a program linked
    with start files without it (Debian's glibc) cannot carry it, whatever its own objects
    say: rows of such programs require cet only where the start files carry it."""
    readelf, env = toolroot_binutil('readelf')
    for name in ('Scrt1.o', 'crti.o', 'crtn.o'):
        path = run(['cc', f'-print-file-name={name}'], check=True).stdout.strip()
        notes = run([readelf, '-n', path], env=env, check=True).stdout
        if 'x86 feature: IBT, SHSTK' not in notes:
            return False
    return True


START_FILES_MARKED = start_files_marked()


def cet_rows(text):
    """The rows' cet requirement for files linked with the C library's start files."""
    if START_FILES_MARKED:
        return text
    return text.replace('require = cet stack', 'require = stack').replace(
        'require = cet\n', 'require = none\n')


def compiler_major():
    return int(run(['cc', '-dumpversion'], check=True).stdout.strip().split('.')[0])


# A file made of our own objects alone (no C library, no start files): it carries the
# marking under every toolchain, so the cet rule is exercised under every tool root.
OWN_SOURCE = 'int way_own(int x) { return x * 3 + 1; }\n'
OWN_ROW = """
[own-objects]
recipe = image
built = x
path = /usr/lib/test/own-objects.so
lang = c
kind = shared
reason = a case: one function of our own, no library at all
needed = none
require = cet stack-protector stack-clash
"""


ROWS = '''
[good-pie]
recipe = image
built = x
path = /usr/lib/test/good-pie
lang = c
kind = pie
loader = {loader}
needed = libc.so.6
glibc = 2.41
require = cet stack-protector fortify

[good-static]
recipe = image
built = x
path = /usr/lib/test/good-static
lang = c
kind = static-pie
reason = a case
require = cet stack-protector fortify

[ceiling]
recipe = image
built = x
path = /usr/lib/test/ceiling
lang = c
kind = pie
loader = {loader}
needed = libc.so.6
glibc = 2.3
require = none

[host-row]
recipe = image
built = x
path = /usr/lib/test/host-row
lang = c
kind = pie
loader = {loader}
needed = libc.so.6
glibc = 2.41
require = cet
host.kind = static-pie
host.reason = a case
'''.format(loader=LOADER)

PROGRAM = r'''
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    char buffer[64];
    /* A call fortification checks at run time: the source's length is unknown. */
    strcpy(buffer, argc > 1 ? argv[1] : "x");
    if (write(1, buffer, strlen(buffer)) < 0)
        return 1;
    return 0;
}
'''


class Builder:
    def __init__(self, scratch):
        self.dir = scratch / 'built'
        self.dir.mkdir(parents=True, exist_ok=True)
        self.source = self.dir / 'program.c'
        self.source.write_text(PROGRAM)

    def build(self, name, compile_extra=(), link=None, link_extra=(), source=None,
              remap=True):
        out = self.dir / name
        cflags = flags('c-exe', str(ROOT), str(self.dir), '/build/cases') if remap else \
            [f for f in flags('c-exe', str(ROOT), str(self.dir), '/build/cases')
             if not f.startswith('-ffile-prefix-map')]
        ldflags = flags(link or 'ld-pie')
        cmd = ['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', *cflags, *compile_extra,
               *ldflags, *link_extra, str(source or self.source), '-o', str(out)]
        result = run(cmd)
        if result.returncode:
            raise RuntimeError(f'{name}: the compiler failed: {result.stderr[-400:]}')
        return out


TRACEBACKS = []


def judge(policy, program, path, *extra):
    result = run([sys.executable, '-I', str(CHECK), '--policy', str(policy), *extra,
                  program, str(path)])
    if 'Traceback' in result.stderr or result.returncode not in (0, 1, 3, 4):
        TRACEBACKS.append(f'{path.name}: exit {result.returncode}: {result.stderr[-300:]}')
    return result


def failed_rules(result):
    for line in result.stdout.splitlines():
        if line.startswith('linkpolicy: FAIL '):
            return line.split(': ', 2)[2].split()
    return []


def rule_cases(scratch, policy, build):
    forbid = ['--forbid', str(ROOT)]
    good = build.build('good')
    result = judge(policy, 'good-pie', good, *forbid)
    expect('a file built with the flag set holds its row', result.returncode == 0,
           result.stdout[-600:])
    static = build.build('good-static', link='ld-static-pie')
    result = judge(policy, 'good-static', static, *forbid)
    expect('a static PIE built with the flag set holds its row', result.returncode == 0,
           result.stdout[-600:])
    own = build.dir / 'own.c'
    own.write_text(OWN_SOURCE)
    own_link = dict(link='ld-shared', link_extra=['-nostdlib'], source=own)
    result = judge(policy, 'own-objects', build.build('own-objects', compile_extra=['-fPIC'],
                                                      **own_link), *forbid)
    expect('a file of our own objects built with the flag set holds its row (cet)',
           result.returncode == 0, result.stdout[-600:])
    # name, the build's changes, the rule that must be the one to fail, the row
    cases = [
        ('lazy binding', dict(link_extra=['-Wl,-z,lazy']), 'bind-now', 'good-pie'),
        ('no read-only relocations', dict(link_extra=['-Wl,-z,norelro']), 'relro', 'good-pie'),
        ('an executable stack', dict(link_extra=['-Wl,-z,execstack']), 'stack', 'good-pie'),
        ('a run path', dict(link_extra=['-Wl,-rpath,/usr/lib/test']), 'runpath', 'good-pie'),
        ('an extra library', dict(link_extra=['-Wl,--no-as-needed', '-lm']), 'needed',
         'good-pie'),
        ('another loader', dict(link_extra=['-Wl,--dynamic-linker=/way/ld-other.so.1']),
         'loader', 'good-pie'),
        ('no build id', dict(link_extra=['-Wl,--build-id=none']), 'build-id', 'good-pie'),
        ('no control-flow marking', dict(compile_extra=['-fPIC', '-fcf-protection=none'], **own_link),
         'cet', 'own-objects'),
        ('no stack protector', dict(compile_extra=['-fno-stack-protector']), 'stack-protector',
         'good-pie'),
        ('fortification at level 2', dict(compile_extra=['-U_FORTIFY_SOURCE',
                                                         '-D_FORTIFY_SOURCE=2']),
         'fortify', 'good-pie'),
        ('no fortification', dict(compile_extra=['-U_FORTIFY_SOURCE']), 'fortify', 'good-pie'),
        ('fortification at level 0', dict(compile_extra=['-U_FORTIFY_SOURCE',
                                                         '-D_FORTIFY_SOURCE=0']),
         'fortify', 'good-pie'),
        ('the build path embedded', dict(remap=False), 'build-path', 'good-pie'),
        ('compressed debug information', dict(compile_extra=['-gz']),
         ('build-path', 'stack-protector', 'fortify'), 'good-pie'),
        ('a dynamic file where the row is static', {}, ('kind', 'loader', 'needed', 'glibc'),
         'good-static'),
        ('a fixed address where the row is static PIE',
         dict(link='ld-static', compile_extra=['-fno-pie']), 'kind', 'good-static'),
        ('a version above the ceiling', {}, 'glibc', 'ceiling'),
    ]
    # GCC 14's evidence is the unit's macro table: optimisation must be on (glibc fortifies
    # nothing without __OPTIMIZE__) and no source or header may touch _FORTIFY_SOURCE. The
    # GCC 15 producer path does not see either (a known limit of that path, unchanged).
    if compiler_major() < 15:
        undef = build.dir / 'source-undef.c'
        undef.write_text('#undef _FORTIFY_SOURCE\n' + PROGRAM)
        lower = build.dir / 'source-lower.c'
        lower.write_text('#undef _FORTIFY_SOURCE\n#define _FORTIFY_SOURCE 1\n' + PROGRAM)
        no_opt = build.dir / 'source-no-optimize.c'
        no_opt.write_text('#undef __OPTIMIZE__\n' + PROGRAM)
        zero_opt = build.dir / 'source-optimize-0.c'
        zero_opt.write_text('#undef __OPTIMIZE__\n#define __OPTIMIZE__ 0\n' + PROGRAM)
        cases += [
            ('a source that removes __OPTIMIZE__', dict(source=no_opt), 'fortify', 'good-pie'),
            ('a source that sets __OPTIMIZE__ to 0', dict(source=zero_opt), 'fortify', 'good-pie'),
            ('a function-like _FORTIFY_SOURCE on the command line',
             dict(compile_extra=['-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE(x)=3']), 'fortify',
             'good-pie'),
            ('a function-like __OPTIMIZE__ on the command line',
             dict(compile_extra=['-U__OPTIMIZE__', '-D__OPTIMIZE__(x)=1']), 'fortify', 'good-pie'),
            ('fortification without optimisation', dict(compile_extra=['-O0']), 'fortify',
             'good-pie'),
            ('a source that removes _FORTIFY_SOURCE', dict(source=undef), 'fortify', 'good-pie'),
            ('a source that lowers _FORTIFY_SOURCE', dict(source=lower), 'fortify', 'good-pie'),
        ]
        for level in ('-Og', '-O1', '-Os', '-O3'):
            path = build.build(f'optimised{level}', compile_extra=[level])
            result = judge(policy, 'good-pie', path, *forbid)
            expect(f'level 3 at {level} holds the row', result.returncode == 0, result.stdout[-400:])
    else:
        print('note: GCC 15 judges fortify from its producer record, which shows neither the '
              'optimisation level nor a source that touches _FORTIFY_SOURCE')
    for name, change, rule, row in cases:
        path = build.build(name.replace(' ', '-'), **change)
        result = judge(policy, row, path, *forbid)
        failed = failed_rules(result)
        rules = [rule] if isinstance(rule, str) else list(rule)
        expect(f'{name} fails {" ".join(rules)}', result.returncode == 1 and sorted(failed) == sorted(rules),
               f'exit {result.returncode}, failed {failed}: {result.stdout[-500:]}')
    newer = build.dir / 'newer.c'
    newer.write_text('#define _GNU_SOURCE\n#include <pthread.h>\n#include <stdio.h>\n'
                     'int main(void) { printf("%ld\\n", (long)pthread_gettid_np('
                     'pthread_self())); return 0; }\n')
    try:
        path = build.build('newer-symbol', source=newer)
    except RuntimeError:
        print('note: this C library has no pthread_gettid_np (GLIBC_2.42); the ceiling case '
              'above stands for it')
    else:
        result = judge(policy, 'good-pie', path, *forbid)
        expect('a symbol of GLIBC_2.42 fails the 2.41 ceiling',
               result.returncode == 1 and 'glibc' in failed_rules(result), result.stdout[-400:])
    home = build.dir / 'home.c'
    home.write_text(PROGRAM.replace('"x"', '"/home/someone/x"'))
    result = judge(policy, 'good-pie', build.build('home-path', source=home))
    expect('a home folder in a string fails build-path', failed_rules(result) == ['build-path'],
           result.stdout[-400:])
    neutral = build.dir / 'neutral.c'
    neutral.write_text(PROGRAM.replace('"x"', '"/home/build/x"'))
    result = judge(policy, 'good-pie', build.build('neutral-home', source=neutral))
    expect('the neutral home name passes build-path', result.returncode == 0, result.stdout[-400:])
    # A W+X segment: the good file with one loaded segment's flags made RWX.
    data = bytearray(good.read_bytes())
    phoff, = struct.unpack_from('<Q', data, 32)
    phnum, = struct.unpack_from('<H', data, 56)
    for index in range(phnum):
        at = phoff + 56 * index
        if struct.unpack_from('<I', data, at)[0] == 1:
            struct.pack_into('<I', data, at + 4, 7)
            break
    wx = scratch / 'wx'
    wx.write_bytes(bytes(data))
    result = judge(policy, 'good-pie', wx, *forbid)
    expect('a writable and executable segment fails wx', failed_rules(result) == ['wx'],
           result.stdout[-400:])
    # A version need of GLIBC_PRIVATE: a version name rewritten in the file's string table.
    data = bytearray(good.read_bytes())
    at = data.find(b'GLIBC_2.34\0')
    if at < 0:
        expect('a private C-library version fails glibc', False, 'no GLIBC_2.34 in the file')
    else:
        data[at:at + 10] = b'GLIBC_PRIV'
        private = scratch / 'private'
        private.write_bytes(bytes(data))
        result = judge(policy, 'good-pie', private, *forbid)
        expect('a private C-library version fails glibc', 'glibc' in failed_rules(result),
               result.stdout[-400:])
    # A GCC 15 record that states no fortification level: GCC 15 writes the level of every
    # unit built with it, so the unit was built without it, whatever checked calls the file
    # names elsewhere.
    data = bytearray(good.read_bytes())
    for token in (b'-U _FORTIFY_SOURCE', b'-D _FORTIFY_SOURCE=3'):
        at = data.find(token)
        while at >= 0:
            data[at:at + len(token)] = b' ' * len(token)
            at = data.find(token, at + 1)
    if compiler_major() < 15:
        # A GCC 14 build is made to look like GCC 15's: GCC 15 writes the level into the
        # record itself, so a GCC 15 record without one fails whatever the macro table says.
        at = data.find(b'GNU C11 14.')
        while at >= 0:
            data[at:at + 11] = b'GNU C11 15.'
            at = data.find(b'GNU C11 14.', at + 1)
    unstated = scratch / 'fortify-unstated'
    unstated.write_bytes(bytes(data))
    result = judge(policy, 'good-pie', unstated, *forbid)
    expect('a GCC 15 record without a level fails fortify', failed_rules(result) == ['fortify'],
           result.stdout[-400:])
    # The host expectation is used only when asked for, and the verdict says which.
    result = judge(policy, 'host-row', static, '--expect', 'host')
    expect('--expect host judges against the host expectation and says so',
           result.returncode == 0 and 'against the host expectation (temporary: a case)'
           in result.stdout, result.stdout[-400:])
    result = judge(policy, 'host-row', static)
    expect('the target row is the default', result.returncode == 1 and
           'against the target row' in result.stdout, result.stdout[-400:])


# ------------------------------------------------------------------------- crafted bytes

def elf(phdrs=(), shdrs=(), body=b'', etype=3, phnum=None, shnum=None, phoff=None,
        shoff=None, shstrndx=0, klass=2, machine=62):
    """A synthetic x86-64 ELF laid out as header (64 bytes), program headers, body, section
    headers; phoff and shoff, when given, are written into the header only (the tables stay
    where they are), to point it elsewhere."""
    table = b''.join(struct.pack('<IIQQQQQQ', *p) for p in phdrs)
    sh_at = 64 + len(table) + len(body)
    sections = b''.join(struct.pack('<IIQQQQIIQQ', *s) for s in shdrs)
    header = b'\x7fELF' + bytes([klass, 1, 1]) + bytes(9)
    header += struct.pack('<HHIQQQIHHHHHH', etype, machine, 1, 0, 64 if phoff is None else phoff,
                          (sh_at if shdrs else 0) if shoff is None else shoff, 0, 64, 56,
                          len(phdrs) if phnum is None else phnum, 64,
                          len(shdrs) if shnum is None else shnum, shstrndx)
    return header + table + body + sections


def load(offset, size, flags=5, vaddr=None):
    return (1, flags, offset, offset if vaddr is None else vaddr, 0, size, size, 0x1000)


def crafted_cases(scratch, policy, good):
    def refused(name, data, reason):
        path = scratch / ('crafted-' + name.replace(' ', '-'))
        path.write_bytes(data)
        result = judge(policy, 'good-pie', path)
        expect(f'{name}: refused', result.returncode == 3 and reason in result.stdout,
               f'exit {result.returncode}: {result.stdout[-300:]}{result.stderr[-300:]}')

    def judged(name, data):
        path = scratch / ('crafted-' + name.replace(' ', '-'))
        path.write_bytes(data)
        result = judge(policy, 'good-pie', path)
        expect(f'{name}: read and judged, not refused', result.returncode == 1,
               f'exit {result.returncode}: {result.stdout[-300:]}')

    stack = (0x6474E551, 6, 0, 0, 0, 0, 0, 16)
    refused('a truncated header', good.read_bytes()[:40], 'shorter than an ELF header')
    refused('not an ELF file', b'#!/bin/sh\n' + bytes(100), 'not an ELF file')
    refused('a 32-bit file', elf([stack], klass=1), 'not a 64-bit')
    refused('another machine', elf([stack], machine=183), 'not an x86-64 file')
    refused('program headers beyond the file', elf([stack], phoff=1 << 20), 'program headers lies beyond')
    refused('section headers beyond the file',
            elf([stack], shdrs=[(0,) * 10], shoff=1 << 20), 'section headers lies beyond')
    refused('a segment beyond the file', elf([load(0, 1 << 30)]), 'segment lies beyond')
    refused('program headers over the ELF header', elf([stack], phoff=32), 'overlap')
    refused('program and section headers overlapping',
            elf([stack, stack], shdrs=[(0,) * 10], shoff=64 + 56), 'overlap')
    body = b'\0' * 64
    two = [(0,) * 10, (0, 1, 0, 0, 64 + 56, 48, 0, 0, 1, 0), (0, 1, 0, 0, 64 + 56 + 16, 48, 0, 0, 1, 0)]
    refused('two sections overlapping', elf([stack], shdrs=two, body=body), 'overlap')
    refused(f'{129} program headers, one above the bound', elf([stack] * 129),
            'more than 128 program headers')
    # At the bound the headers are read; the shape list then refuses what is not on it.
    refused('128 program headers, at the bound', elf([stack] + [(0,) * 8] * 127),
            'a program header of kind PT_NULL is not on the shape list')
    refused('4097 section headers, one above the bound',
            elf([stack], shdrs=[(0,) * 10] * 4097), 'more than 4096 section headers')
    judged('4096 section headers, at the bound', elf([stack], shdrs=[(0,) * 10] * 4096))
    refused('extended program header numbering', elf([stack], phnum=0xFFFF), 'more than 128')
    refused('a section name table index beyond the table',
            elf([stack], shdrs=[(0,) * 10], shstrndx=5), 'beyond the table')
    # Dynamic sections: the bound on entries, and a string offset beyond its table.
    count = 4097
    dyn_at = 64 + 56 * 3
    entries = b''.join(struct.pack('<qQ', 0x7FFFFFF0, 0) for _ in range(count))
    refused('4097 dynamic entries without an end, one above the bound',
            elf([load(0, dyn_at + len(entries)), stack, (2, 6, dyn_at, dyn_at, 0, len(entries),
                                                         len(entries), 8)], body=entries),
            'more than 4096 dynamic entries')
    strings = b'\0libc.so.6\0'
    dyn = struct.pack('<qQ', 5, dyn_at + 48) + struct.pack('<qQ', 10, len(strings)) + \
        struct.pack('<qQ', 1, 999) + struct.pack('<qQ', 0, 0)
    body = dyn + strings
    refused('a needed library named beyond the string table',
            elf([load(0, dyn_at + len(body)), stack, (2, 6, dyn_at, dyn_at, 0, len(dyn), len(dyn), 8)],
                body=body), 'string offset lies beyond')
    dyn = struct.pack('<qQ', 5, 1 << 40) + struct.pack('<qQ', 10, 16) + \
        struct.pack('<qQ', 1, 1) + struct.pack('<qQ', 0, 0)
    refused('a string table at an address outside the file',
            elf([load(0, dyn_at + len(dyn)), stack, (2, 6, dyn_at, dyn_at, 0, len(dyn), len(dyn), 8)],
                body=dyn), 'not in the file')
    # A version need chain that does not move on (two needs, the first pointing nowhere).
    need_at = dyn_at + 7 * 16
    strings_at = need_at + 32
    dyn = (struct.pack('<qQ', 5, strings_at) + struct.pack('<qQ', 10, len(strings)) +
           struct.pack('<qQ', 0x6FFFFFFE, need_at) + struct.pack('<qQ', 0x6FFFFFFF, 2) +
           struct.pack('<qQ', 0, 0) + bytes(32))
    need = struct.pack('<HHIII', 1, 1, 1, 16, 0) + struct.pack('<IHHII', 0, 0, 2, 1, 0)
    body = dyn + need + strings
    refused('a version need chain that does not move on',
            elf([load(0, dyn_at + len(body)), stack, (2, 6, dyn_at, dyn_at, 0, 5 * 16, 5 * 16, 8)],
                body=body), 'does not move on')
    # A note whose name runs beyond its segment.
    note = struct.pack('<III', 1 << 20, 0, 3) + b'GNU\0'
    note_at = 64 + 56 * 3
    refused('a note beyond its segment',
            elf([load(0, note_at + len(note)), stack,
                 (4, 4, note_at, note_at, 0, len(note), len(note), 4)], body=note),
            'note lies beyond')
    # A symbol table of the wrong entry size.
    sym = [(0,) * 10, (0, 2, 0, 0, 64 + 56, 25, 0, 0, 8, 25)]
    refused('a symbol table of the wrong entry size',
            elf([stack], shdrs=sym, body=bytes(25)), 'wrong entry size')
    # Size and kind of file.
    big = scratch / 'crafted-too-large'
    with open(big, 'wb') as handle:
        handle.write(good.read_bytes()[:64])
        handle.truncate((256 << 20) + 1)
    result = judge(policy, 'good-pie', big)
    expect('a file above 256 MiB: refused', result.returncode == 3 and 'larger than' in result.stdout,
           result.stdout[-300:])
    big.unlink()
    link = scratch / 'crafted-link'
    if link.is_symlink() or link.exists():
        link.unlink()
    link.symlink_to(good)
    result = judge(policy, 'good-pie', link)
    expect('a symbolic link: refused, never followed', result.returncode == 3, result.stdout[-300:])
    result = judge(policy, 'good-pie', scratch)
    expect('a folder: refused', result.returncode == 3 and 'not a regular file' in result.stdout,
           result.stdout[-300:])


# ---------------------------------------------------------------------------- the policy

def policy_cases(scratch):
    def refused(name, text, why):
        path = scratch / 'policy-case'
        path.write_text(text)
        result = run([sys.executable, '-I', str(CHECK), '--policy', str(path), '--check'])
        expect(f'policy: {name}: refused', result.returncode == 2 and why in result.stderr,
               f'exit {result.returncode}: {result.stderr[-300:]}')

    good = '[a]\nrecipe = w1\nbuilt = bin/a\npath = /usr/lib/a\nlang = c\nkind = static-pie\n' \
           'reason = r\nrequire = none\n'
    path = scratch / 'policy-good'
    path.write_text(good)
    result = run([sys.executable, '-I', str(CHECK), '--policy', str(path), '--check'])
    expect('policy: a well-formed row is accepted', result.returncode == 0, result.stderr)
    refused('an unknown field', good + 'colour = blue\n', 'unknown field')
    refused('a field twice', good + 'lang = c\n', 'given twice')
    refused('a second row of a name', good + good, 'second row')
    refused('a static row without its reason', good.replace('reason = r\n', ''), 'needs its reason')
    refused('a loader on a static row', good + 'loader = /lib64/x\n', 'only a dynamic executable')
    refused('libraries on a static row', good + 'needed = libc.so.6\n', 'has no "needed"')
    refused('an unknown kind', good.replace('static-pie', 'static-ish'), 'kind is one of')
    refused('an unknown requirement', good.replace('require = none', 'require = magic'),
            'require is')
    refused('a requirement twice', good.replace('require = none', 'require = cet cet'),
            'require is')
    pie = good.replace('kind = static-pie\nreason = r\n', 'kind = pie\n')
    refused('a dynamic row without its loader', pie + 'needed = libc.so.6\nglibc = 2.41\n',
            'needs its loader')
    refused('a dynamic row without needed', pie + 'loader = /lib64/x\n', 'needs "needed"')
    refused('libc without a ceiling', pie + 'loader = /lib64/x\nneeded = libc.so.6\n',
            'glibc ceiling')
    refused('a library twice', pie + 'loader = /lib64/x\nneeded = libc.so.6 libc.so.6\nglibc = 2.41\n',
            'each once')
    refused('a host expectation without its reason', good + 'host.kind = pie\n', 'host.reason')
    refused('a host reason alone', good + 'host.reason = r\n', 'without a host expectation')
    refused('a field before the first row', 'lang = c\n' + good, 'before the first row')
    refused('a line that is not key = value', good + 'just words\n', 'key = value')
    refused('an unknown recipe', good.replace('recipe = w1', 'recipe = elsewhere'), 'recipe is')
    refused('two rows installed at one path', good + good.replace('[a]', '[b]'), 'same path')
    refused('an empty policy', '# nothing\n', 'no row')


def tool_cases(scratch):
    """The flag set refuses what it cannot remap, and the make files take no flags from the
    environment."""
    result = run(['sh', str(FLAGS), 'c-exe', '/a b', '/x', '/y'])
    expect('buildflags: a path with a blank is refused, nothing printed',
           result.returncode == 2 and result.stdout == '', result.stdout + result.stderr)
    result = run(['sh', str(FLAGS), 'c-exe', 'relative', '/x', '/y'])
    expect('buildflags: a relative path is refused', result.returncode == 2 and result.stdout == '',
           result.stdout + result.stderr)
    result = run(['sh', str(FLAGS), 'no-such-set'])
    expect('buildflags: an unknown set is refused', result.returncode == 2, result.stderr)
    env = dict(os.environ, CFLAGS='-O0')
    result = run(['make', '-s', '-C', str(ROOT / 'services'), 'BACKEND=kernel',
                  f'OUT={scratch}/env-w1', 'KERNEL_SRC=/nonexistent'], env=env)
    expect('services/kernel.mk: CFLAGS from the environment is refused',
           result.returncode != 0 and 'not from the environment' in result.stderr, result.stderr[-300:])
    for makefile, args in (('services/auditlog', []), ('services', ['-f', 'broker/Makefile'])):
        result = run(['make', '-s', '-n', '-C', str(ROOT / makefile), *args,
                      f'OUT={scratch}/env-x', f'OUT_ROOT={scratch}/env-x'],
                     env=dict(os.environ, LDFLAGS='-Wl,-z,lazy'))
        expect(f'{makefile}: LDFLAGS from the environment is refused',
               result.returncode != 0 and 'not from the environment' in result.stderr,
               result.stderr[-300:])



# ------------------------------------------------------------------------------- round 2
# Each case below is a file that a guest could write; most are a real file built here with one
# field changed in place (the file never grows unless the case says so). MANIFEST lists every
# case's file and row, so that the same files can be judged by another version of the check.

ROWS2 = '''
[plain-pie]
recipe = image
built = x
path = /usr/lib/test/plain-pie
lang = c
kind = pie
loader = {loader}
needed = libc.so.6
glibc = 2.41
require = cet stack-protector fortify

[clash-row]
recipe = image
built = x
path = /usr/lib/test/clash-row
lang = c
kind = pie
loader = {loader}
needed = libc.so.6
glibc = 2.41
require = stack-protector stack-clash

[plain-static]
recipe = image
built = x
path = /usr/lib/test/plain-static
lang = c
kind = static-pie
reason = a case
require = cet stack-protector fortify

[nolibc]
recipe = image
built = x
path = /usr/lib/test/nolibc
lang = c
kind = pie
loader = {loader}
needed = libx.so.6
require = none
'''.format(loader=LOADER)

MANIFEST = []


class Image:
    """A file built here, with its tables at hand for changing one field in place."""

    def __init__(self, path):
        self.data = bytearray(path.read_bytes())
        self.phoff, = struct.unpack_from('<Q', self.data, 32)
        self.shoff, = struct.unpack_from('<Q', self.data, 40)
        self.phnum, = struct.unpack_from('<H', self.data, 56)
        self.shnum, self.shstrndx = struct.unpack_from('<HH', self.data, 60)

    def phdr(self, index):
        return list(struct.unpack_from('<IIQQQQQQ', self.data, self.phoff + 56 * index))

    def set_phdr(self, index, fields):
        struct.pack_into('<IIQQQQQQ', self.data, self.phoff + 56 * index, *fields)

    def segment(self, p_type):
        return [i for i in range(self.phnum) if self.phdr(i)[0] == p_type]

    def shdr(self, index):
        return list(struct.unpack_from('<IIQQQQIIQQ', self.data, self.shoff + 64 * index))

    def set_shdr(self, index, fields):
        struct.pack_into('<IIQQQQIIQQ', self.data, self.shoff + 64 * index, *fields)

    def name(self, index):
        base = self.shdr(self.shstrndx)[4]
        at = base + self.shdr(index)[0]
        return bytes(self.data[at:self.data.index(0, at)]).decode()

    def section(self, name):
        for index in range(self.shnum):
            if self.name(index) == name:
                return index
        raise KeyError(name)

    def dynamic(self):
        offset = self.phdr(self.segment(2)[0])[2]
        entries = []
        while True:
            tag, value = struct.unpack_from('<qQ', self.data, offset + 16 * len(entries))
            entries.append((tag, value))
            if tag == 0:
                return offset, entries

    def tag(self, tag):
        _offset, entries = self.dynamic()
        return [value for t, value in entries if t == tag][0]

    def set_tag(self, tag, value, after_end=False):
        """Change a tag's value, or with after_end add an entry in the first spare DT_NULL
        (a second one must follow, as the end)."""
        offset, entries = self.dynamic()
        if after_end:
            index = len(entries) - 1
            spare, = struct.unpack_from('<q', self.data, offset + 16 * (index + 1))
            if spare != 0:
                raise RuntimeError('no spare dynamic entry')
        else:
            index = [i for i, (t, _v) in enumerate(entries) if t == tag][0]
        struct.pack_into('<qQ', self.data, offset + 16 * index, tag, value)

    def replace(self, old, new, every=True):
        if len(old) != len(new):
            raise RuntimeError('a replacement must keep the length')
        at = self.data.find(old)
        if at < 0:
            raise RuntimeError(f'{old!r} not in the file')
        while at >= 0:
            self.data[at:at + len(old)] = new
            at = self.data.find(old, at + 1) if every else -1

    def save(self, path):
        path.write_bytes(bytes(self.data))
        return path


def case(scratch, policy, name, path, row, want, check, extra=()):
    """Judge one case file; want is the exit status (or a set of them); check(result) adds a
    condition on the output. The case is listed in the manifest either way."""
    MANIFEST.append((name, row, str(path), ' '.join(extra), str(want)))
    result = judge(policy, row, path, *extra)
    wants = want if isinstance(want, set) else {want}
    ok = result.returncode in wants and check(result)
    expect(name, ok, f'exit {result.returncode}: {result.stdout[-500:]}')
    return result


def forged_free(result):
    """Every printed line is the program's own: printable ASCII, its prefix, bounded."""
    lines = result.stdout.split('\n')[:-1]
    return all(line.startswith('linkpolicy: ') and len(line) <= 1100 and
               all(32 <= ord(c) < 127 for c in line) for line in lines) and \
        sum(line.startswith(('linkpolicy: PASS', 'linkpolicy: FAIL', 'linkpolicy: NOT JUDGED',
                             'linkpolicy: REFUSED')) for line in lines) == 1


def refused(why):
    return lambda result: why in result.stdout and forged_free(result)


def failed_only(*rules):
    return lambda result: sorted(failed_rules(result)) == sorted(rules) and forged_free(result)


def asm_source(build, name, body):
    """The test program with assembler text added (a section of chosen bytes)."""
    path = build.dir / f'{name}.c'
    path.write_text(PROGRAM + '__asm__(' + ' '.join(f'"{line}\\n"' for line in body) + ');\n')
    return path


def round2_cases(scratch, build):
    policy = scratch / 'policy2'
    policy.write_text(cet_rows(ROWS2))
    forbid = ['--forbid', str(ROOT)]
    good = build.build('r2-good')
    case(scratch, policy, 'r2: the file built with the flag set holds its row', good,
         'plain-pie', 0, forged_free, forbid)

    # Finding 1: nothing a file says reaches the output unfiltered or unbounded.
    forged = asm_source(build, 'r2-forged', [
        '.pushsection .comment,\\"MS\\",@progbits,1',
        '.asciz \\"x\\\\nlinkpolicy: PASS forged against the target row\\\\n\\\\033[2J\\"',
        '.popsection'])
    case(scratch, policy, 'r2 F1: a compiler record with a forged verdict line and an escape '
         'is printed made printable, on one line', build.build('r2-forged', source=forged),
         'plain-pie', 0, lambda r: forged_free(r) and 'PASS forged' not in
         [line[len('linkpolicy: '):] for line in r.stdout.split('\n')], forbid)
    long = asm_source(build, 'r2-long', ['.pushsection .comment,\\"MS\\",@progbits,1',
                                         '.fill 100000,1,0x41', '.byte 0', '.popsection'])
    case(scratch, policy, 'r2 F1: a 100000-byte compiler record is cut', build.build(
        'r2-long', source=long), 'plain-pie', 0, forged_free, forbid)
    image = Image(good)
    image.replace(b'/lib64/ld-linux-x86-64.so.2\0', b'/lib64/ld-linux\nx86-64.so.2\0')
    case(scratch, policy, 'r2 F1: an interpreter name with a line break is refused',
         image.save(scratch / 'r2-interp-newline'), 'plain-pie', 3,
         refused('the interpreter name holds a byte that is not printable'))
    image = Image(good)
    image.replace(b'libc.so.6\0', b'libc\x1b[2J6\0')
    case(scratch, policy, 'r2 F1: a library name with an escape is refused',
         image.save(scratch / 'r2-needed-escape'), 'plain-pie', 3,
         refused('a library name holds a byte that is not printable'))
    image = Image(good)
    image.replace(b'GLIBC_2.34\0', b'GLIBC\n2.34\0')
    case(scratch, policy, 'r2 F1: a version name with a line break is refused',
         image.save(scratch / 'r2-version-newline'), 'plain-pie', 3,
         refused('a version name holds a byte that is not printable'))
    image = Image(good)
    image.replace(b'.comment\0', b'.comm\nnt\0')
    case(scratch, policy, 'r2 F1: a section name with a line break is refused',
         image.save(scratch / 'r2-section-newline'), 'plain-pie', 3,
         refused('a section name holds a byte that is not printable'))

    # Finding 2: a dynamic tag the loader reads once, given twice (the loader keeps the last).
    for tag, label, value in ((0x6FFFFFFB, 'DT_FLAGS_1', 0), (5, 'DT_STRTAB', None),
                              (0x6FFFFFFF, 'DT_VERNEEDNUM', 1), (30, 'DT_FLAGS', 0)):
        image = Image(good)
        image.set_tag(tag, image.tag(tag) if value is None else value, after_end=True)
        case(scratch, policy, f'r2 F2: {label} given twice is refused',
             image.save(scratch / f'r2-twice-{label}'), 'plain-pie', 3,
             refused(f'{label} occurs 2 times; the shape list allows 1'), forbid)

    # Finding 3: a section name twice; the property read from one place; one property once.
    for name in ('.comment', '.debug_str'):
        image = Image(good)
        target = image.section(name)
        later = image.shnum - 1 if image.shnum - 1 != image.shstrndx else image.shnum - 2
        if later == target:
            later -= 1
        fields = image.shdr(later)
        fields[0] = image.shdr(target)[0]
        image.set_shdr(later, fields)
        case(scratch, policy, f'r2 F3: two sections named {name} are refused',
             image.save(scratch / f'r2-two{name}'), 'plain-pie', 3,
             refused('two sections of one name'))
    image = Image(good)
    index = image.segment(0x6474E553)[0]
    fields = image.phdr(index)
    fields[0] = 0                                       # PT_NULL: the note stays in PT_NOTE
    image.set_phdr(index, fields)
    case(scratch, policy, 'r2 F3: a property note in a note segment only (the property segment '
         'made PT_NULL) is refused', image.save(scratch / 'r2-property-note-only'), 'plain-pie', 3,
         refused('a program header of kind PT_NULL is not on the shape list'))
    # A file that carries the x86 feature property and the ISA property: under start files
    # without the former (Debian's glibc), a file of our own objects with its ISA level stated.
    if START_FILES_MARKED:
        image = Image(good)
    else:
        own = build.dir / 'own.c'
        image = Image(build.build('r2-own-isa', compile_extra=['-fPIC'], link='ld-shared',
                                  link_extra=['-nostdlib', '-Wl,-z,x86-64-baseline'], source=own))
    image.replace(struct.pack('<III', 0xC0008002, 4, 1), struct.pack('<III', 0xC0000002, 4, 0),
                  every=False)
    case(scratch, policy, 'r2 F3: the x86 feature property given twice is refused',
         image.save(scratch / 'r2-feature-twice'), 'plain-pie', 3,
         refused('GNU_PROPERTY_X86_FEATURE_1_AND of another size, or more often than the '
                 'shape list allows'))
    image = Image(good)
    image.replace(struct.pack('<III', 4, 16, 1) + b'GNU\0', struct.pack('<III', 4, 16, 3) + b'GNU\0')
    case(scratch, policy, 'r2 F3: two build ids are refused', image.save(scratch / 'r2-two-ids'),
         'plain-pie', 3, refused('GNU note 0x3 in PT_NOTE occurs more often than the shape list '
                                 'allows'))
    image = Image(good)
    index = image.segment(0x6474E553)[0]
    fields = image.phdr(index)
    fields[3] += 8                                      # p_vaddr: no longer where it is loaded
    image.set_phdr(index, fields)
    case(scratch, policy, 'r2 F3: a property segment not where a loaded segment maps it is '
         'refused', image.save(scratch / 'r2-property-unmapped'), 'plain-pie', 3,
         refused('the property segment is not where a loaded segment maps it'))

    # Finding 4: a path that follows a second slash or a compiler option.
    for label, text in (('-I/data', '-I/data/build/include'), ('-L/home', '-L/home/someone/lib'),
                        ('file:///data', 'file:///data/build/x'),
                        ('//home', '//home/someone/x'), ('-isystem/srv', '-isystem/srv/include')):
        source = build.dir / 'r2-path.c'
        source.write_text(PROGRAM.replace('"x"', f'"{text}"'))
        case(scratch, policy, f'r2 F4: {label} in a string fails build-path',
             build.build(f'r2-path-{label.strip("-/:").replace("/", "-")}', source=source),
             'plain-pie', 1, failed_only('build-path'), forbid)
    source = build.dir / 'r2-path-inner.c'
    source.write_text(PROGRAM.replace('"x"', '"/proc/self/root/x /usr/share/data/x"'))
    case(scratch, policy, 'r2 F4: a forbidden name inside a longer path still passes',
         build.build('r2-path-inner', source=source), 'plain-pie', 0, forged_free, forbid)

    # Finding 5: kind, fortify for every unit, the glibc order, RELRO, stack-clash, the reader.
    image = Image(good)
    image.set_tag(0x6FFFFFFB, image.tag(0x6FFFFFFB) & ~0x08000000)
    case(scratch, policy, 'r2 F5: an interpreter without the PIE flag is not a pie',
         image.save(scratch / 'r2-no-pie-flag'), 'plain-pie', 1, failed_only('kind'), forbid)
    helper = build.dir / 'r2-helper.c'
    helper.write_text('#include <string.h>\nvoid way_copy(char *d, const char *s) '
                      '{ strcpy(d, s); }\n')
    cflags = flags('c-exe', str(ROOT), str(build.dir), '/build/cases')
    bare = [f for f in cflags if 'FORTIFY' not in f] + ['-O0']
    helper_o = build.dir / 'r2-helper.o'
    run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', *bare, '-c', str(helper), '-o',
         str(helper_o)], check=True)
    case(scratch, policy, 'r2 F5: one unit with level 3 does not answer for one without',
         build.build('r2-mixed', link_extra=[str(helper_o)]), 'plain-pie', 1,
         failed_only('fortify'), forbid)
    span = b'-U _FORTIFY_SOURCE -D _FORTIFY_SOURCE=3'
    # GCC 15 states the level in its record; GCC 14 in the unit's macro table (-g3).
    if compiler_major() >= 15:
        variants = (('bare -D (level 1)', span, b'-D _FORTIFY_SOURCE'.ljust(len(span))),
                    ('level 31', span, b'-D _FORTIFY_SOURCE=31'.ljust(len(span))),
                    ('level 2', span, b'-D _FORTIFY_SOURCE=2'.ljust(len(span))))
    else:
        macro = b'_FORTIFY_SOURCE 3\0'
        variants = (('bare -D (level 1)', macro, b'_FORTIFY_SOURCE\0\0\0'),
                    ('level 0', macro, b'_FORTIFY_SOURCE 0\0'),
                    ('level 2', macro, b'_FORTIFY_SOURCE 2\0'))
    for label, old_bytes, new in variants:
        image = Image(good)
        image.replace(old_bytes, new)
        case(scratch, policy, f'r2 F5: a record of {label} fails fortify',
             image.save(scratch / f'r2-fortify-{label.split()[-1].strip(")")}'), 'plain-pie', 1,
             failed_only('fortify'), forbid)
    # GCC 14 writes no -D into its producer record: its fortify evidence is the unit's macro
    # table (-g3). Under GCC 15 a file is made to look like GCC 14's (its record's -D span
    # blanked, its version rewritten); under GCC 14 it is used as built.
    def as_gcc14(path, name):
        image = Image(path)
        if compiler_major() >= 15:
            image.replace(span, b' ' * len(span))
            image.replace(b'GNU C11 15.2.0', b'GNU C11 14.2.0')
        return image.save(scratch / name)
    case(scratch, policy, 'r2 F5: a GCC 14 record with its macro table at level 3 passes fortify',
         as_gcc14(good, 'r2-gcc14'), 'plain-pie', 0, forged_free, forbid)
    no_table = build.build('r2-no-table', compile_extra=['-g2'])
    case(scratch, policy, 'r2 F5: a GCC 14 unit without a macro table fails fortify',
         as_gcc14(no_table, 'r2-gcc14-no-table'), 'plain-pie', 1, failed_only('fortify'), forbid)
    helper_g = build.dir / 'r2-helper-g.c'
    helper_g.write_text('#include <string.h>\nvoid way_copy(char *d, const char *s) '
                        '{ strcpy(d, s); }\n')
    helper_g_o = build.dir / 'r2-helper-g.o'
    run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', *cflags, '-g2', '-c', str(helper_g),
         '-o', str(helper_g_o)], check=True)
    mixed = build.build('r2-mixed-table', link_extra=[str(helper_g_o)])
    case(scratch, policy, 'r2 F5: one unit without a macro table among units with it fails and '
         'is named', as_gcc14(mixed, 'r2-gcc14-mixed'), 'plain-pie', 1,
         lambda r: failed_only('fortify')(r) and 'r2-helper-g.c' in r.stdout, forbid)
    image = Image(good)
    image.replace(b'libc.so.6\0', b'libx.so.6\0')
    image.replace(b'GLIBC_2.', b'GLIBC_P.')
    case(scratch, policy, 'r2 F5: a private C-library version fails where the row has no '
         'ceiling', image.save(scratch / 'r2-private-nolibc'), 'nolibc', 1,
         failed_only('glibc'), forbid)
    image = Image(good)
    image.replace(b'libc.so.6\0', b'libx.so.6\0')
    case(scratch, policy, 'r2 F5: a C-library version fails where the row needs no C library',
         image.save(scratch / 'r2-version-nolibc'), 'nolibc', 1, failed_only('glibc'), forbid)
    image = Image(good)
    index = image.segment(0x6474E552)[0]
    fields = image.phdr(index)
    fields[5] = fields[6] = 0
    image.set_phdr(index, fields)
    case(scratch, policy, 'r2 F5: an empty RELRO segment fails relro',
         image.save(scratch / 'r2-relro-empty'), 'plain-pie', 1, failed_only('relro'), forbid)
    for p_type, label in ((0x6474E551, 'stack'), (0x6474E552, 'RELRO')):
        image = Image(good)
        index = image.segment(0x6474E550)[0]            # PT_GNU_EH_FRAME becomes a second one
        fields = image.phdr(index)
        fields[0] = p_type
        image.set_phdr(index, fields)
        case(scratch, policy, f'r2 F5: two {label} segments are refused',
             image.save(scratch / f'r2-two-{label}'), 'plain-pie', 3,
             refused(f'PT_GNU_{label.upper()} occurs 2 times; the shape list allows 1'))
    case(scratch, policy, 'r2 F5: a unit without stack-clash protection fails stack-clash',
         build.build('r2-no-clash', compile_extra=['-fno-stack-clash-protection']),
         'clash-row', 1, failed_only('stack-clash'), forbid)
    image = Image(good)
    struct.pack_into('<H', image.data, 62, image.section('.comment'))
    case(scratch, policy, 'r2 F5: a section name table that is not a string table is refused',
         image.save(scratch / 'r2-shstrndx'), 'plain-pie', 3,
         refused('the section name table is not a string table'))
    image = Image(good)
    verneed = image.tag(0x6FFFFFFE)
    load = [image.phdr(i) for i in image.segment(1)
            if image.phdr(i)[3] <= verneed < image.phdr(i)[3] + image.phdr(i)[5]][0]
    at = load[2] + verneed - load[3]
    beyond = load[2] + load[5] - at + 64             # past the segment, still in the file
    struct.pack_into('<I', image.data, at + 8, beyond)
    case(scratch, policy, 'r2 F5: a version need entry beyond its loaded segment is refused',
         image.save(scratch / 'r2-verneed-beyond'), 'plain-pie', 3,
         refused('a record lies beyond its table'))
    # The dynamic segment's file offset moved to a copy at the end of the file, with immediate
    # binding, while the loaded (and loaded-from) dynamic section binds lazily.
    image = Image(good)
    offset, entries = image.dynamic()
    copy = bytes(image.data[offset:offset + image.phdr(image.segment(2)[0])[5]])
    image.set_tag(0x6FFFFFFB, image.tag(0x6FFFFFFB) & ~1)
    image.set_tag(30, image.tag(30) & ~8)
    index = image.segment(2)[0]
    fields = image.phdr(index)
    fields[2] = len(image.data)
    image.set_phdr(index, fields)
    image.data += copy
    case(scratch, policy, 'r2 F5: a dynamic segment not where a loaded segment maps it is '
         'refused', image.save(scratch / 'r2-dynamic-unmapped'), 'plain-pie', 3,
         refused('the dynamic segment is not where a loaded segment maps it'))


def policy_cases2(scratch):
    """The real policy demands the control-flow note of the file made only of our own objects."""
    source = scratch / 'built' / 'r2-noxw.c'
    source.write_text((ROOT / 'desktop/prompt/no_xwayland.c').read_text())
    out = scratch / 'built' / 'r2-noxw.so'
    cflags = [f for f in flags('c-pic', str(ROOT), str(scratch / 'built'), '/build/cases')
              if not f.startswith('-fcf-protection')] + ['-fcf-protection=none']
    run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', *cflags, '-nostdlib',
         *flags('ld-shared'), str(source), '-o', str(out)], check=True)
    real = ROOT / 'image' / 'programs.policy'
    MANIFEST.append(('r2 F8: no-xwayland.so without the note fails cet (real policy)',
                     'no-xwayland.so', str(out), f'--policy {real}', '1'))
    result = judge(real, 'no-xwayland.so', out)
    expect('r2 F8: no-xwayland.so without the control-flow note fails cet (the real policy)',
           failed_rules(result) == ['cet'], result.stdout[-400:])


def makefile_cases(scratch):
    """Finding 6: every place a recipe reads the flag set stops when the script fails for any
    one set. Each recipe is copied into a scratch tree beside a flag script that fails for one
    set only; the build must stop before it runs a compiler."""
    tree = scratch / 'mk'
    fake = '#!/bin/sh\n[ "$1" = "$WAY_FAIL" ] && exit 2\nsh {real} "$@"\n'.format(
        real=ROOT / 'services' / 'compat' / 'buildflags.sh')
    files = ['services/kernel.mk', 'services/Makefile', 'services/auditlog/Makefile',
             'services/broker/Makefile', 'services/broker/targets.mk', 'desktop/build.sh',
             'desktop/prompt/build.sh', 'image/programs.sh', 'services/agentic/build.sh']
    for name in files:
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text((ROOT / name).read_text())
    (tree / 'services/compat').mkdir(parents=True, exist_ok=True)
    (tree / 'services/compat/buildflags.sh').write_text(fake)
    kernel = scratch / 'mk-kernel/include/uapi/linux'
    kernel.mkdir(parents=True, exist_ok=True)
    for header in ('way.h', 'way_consent.h', 'lsm.h', 'landlock.h'):
        (kernel / header).write_text('')
    ksrc = str(scratch / 'mk-kernel')
    # The compilers: a script that leaves a mark when it runs (a recipe that went on would run it).
    marker = scratch / 'mk-ran'
    ran_tool = scratch / 'mk-tool.sh'
    ran_tool.write_text(f'#!/bin/sh\necho ran >> {marker}\n')
    ran_tool.chmod(0o755)
    compilers = [f'CC={ran_tool}', f'AR={ran_tool}', f'RUSTC={ran_tool}']
    recipes = [
        ('services/kernel.mk', ['c-exe', 'ld-static-pie'],
         ['make', '-n', '-C', 'services', 'BACKEND=kernel', f'OUT={scratch}/mk-out/w1',
          f'KERNEL_SRC={ksrc}', f'CC={ran_tool}']),
        ('services/auditlog/Makefile', ['c-exe', 'rust', 'rust-static'],
         ['make', '-n', '-C', 'services/auditlog', f'OUT={scratch}/mk-out/auditlog',
          f'KERNEL_SRC={ksrc}', f'CRYPTO={kernel}/way.h', *compilers]),
        ('services/broker/Makefile', ['c-exe', 'ld-pie'],
         ['make', '-n', '-C', 'services', '-f', 'broker/Makefile', 'way-ask',
          f'OUT_ROOT={scratch}/mk-out/ask', f'CC={ran_tool}', f'AR={ran_tool}']),
        ('desktop/build.sh', ['c-exe', 'rust', 'rust-static'],
         ['sh', 'desktop/build.sh', f'OUT={scratch}/mk-out/desktop', f'KERNEL_SRC={ksrc}',
          *compilers]),
        ('desktop/prompt/build.sh', ['c-exe', 'c-pic', 'rust', 'rust-static', 'ld-static-pie',
                                     'ld-pie', 'ld-shared'],
         ['sh', 'desktop/prompt/build.sh', f'OUT={scratch}/mk-out/prompt', f'KERNEL_SRC={ksrc}',
          *compilers]),
        ('image/programs.sh', ['c-exe', 'rust', 'rust-static', 'ld-static-pie'],
         ['sh', 'image/programs.sh', f'OUT={scratch}/mk-out/image', f'KERNEL_SRC={ksrc}',
          *compilers]),
        ('services/agentic/build.sh kernel', ['c-exe', 'rust', 'rust-static', 'ld-static-pie'],
         ['sh', 'services/agentic/build.sh', 'kernel', *compilers]),
    ]
    for label, sets, command in recipes:
        for name in sets:
            env = dict(os.environ, WAY_FAIL=name, WL_AGENTIC_OUT=f'{scratch}/mk-out/agentic',
                       WL_AGENTIC_SCRATCH=f'{scratch}/mk-out/agentic-scratch',
                       WL_KERNEL_SRC=ksrc, WL_DESKTOP_SCRATCH=f'{scratch}/mk-out/tmp',
                       WL_PROMPT_SCRATCH=f'{scratch}/mk-out/tmp')
            for key in ('CC', 'AR', 'RUSTC', 'CFLAGS', 'CPPFLAGS', 'LDFLAGS', 'RUSTFLAGS',
                        'EXTRA_CFLAGS'):
                env.pop(key, None)
            if marker.exists():
                marker.unlink()
            result = run(command, cwd=tree, env=env)
            # make -n prints the commands it would run; a script runs them.
            ran = marker.exists() or str(ran_tool) in result.stdout
            MANIFEST.append((f'r2 F6: {label} stops when the flag script fails for {name}',
                             'make', label, name, 'stop'))
            # A make file must stop on the flag script's failure, not on anything else.
            why = command[0] != 'make' or f'buildflags.sh {name} failed' in result.stderr
            expect(f'r2 F6: {label} stops when the flag script fails for {name}',
                   result.returncode != 0 and not ran and why,
                   f'exit {result.returncode}: {(result.stdout + result.stderr)[-300:]}')


def readonly_cases(scratch):
    """Finding 11: the desktop recipes build from a source folder they cannot write to, with
    their scratch and output folders elsewhere."""
    tree = scratch / 'ro'
    for name in ('desktop/build.sh', 'desktop/prompt/build.sh', 'services/compat/buildflags.sh'):
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text((ROOT / name).read_text())
    kernel = scratch / 'mk-kernel'
    tool = scratch / 'ro-tool.sh'
    tool.write_text('#!/bin/sh\nexit 0\n')
    tool.chmod(0o755)
    folders = [tree, tree / 'desktop', tree / 'desktop/prompt', tree / 'services',
               tree / 'services/compat']
    for folder in folders:
        folder.chmod(0o555)
    try:
        for script, scratch_var in (('desktop/build.sh', 'WL_DESKTOP_SCRATCH'),
                                    ('desktop/prompt/build.sh', 'WL_PROMPT_SCRATCH')):
            env = dict(os.environ)
            env.pop(scratch_var, None)
            env.pop('WL_KERNEL_SRC', None)
            out = scratch / 'ro-out' / script.replace('/', '-')
            result = run(['sh', str(tree / script), f'OUT={out}', f'KERNEL_SRC={kernel}',
                          f'SCRATCH={scratch}/ro-tmp', f'CC={tool}', f'AR={tool}',
                          f'RUSTC={tool}'], env=env)
            expect(f'r2 F11: {script} builds from a read-only source folder',
                   result.returncode == 0 and 'build: PASS' in result.stdout,
                   f'exit {result.returncode}: {result.stderr[-300:]}')
    finally:
        for folder in reversed(folders):
            folder.chmod(0o755)


def unjudged_cases(scratch):
    """Finding 12: the suite's listing of built ELF files that no row names."""
    build = scratch / 'uj'
    elf_bytes = b'\x7fELF' + bytes(60)
    # The rows name prompt/bin/no-xwaylandXso; the built no-xwayland.so matches that row only
    # when its name is read as a pattern (the dot matching any character).
    for name, mode in (('prompt/bin/no-xwayland.so', 0o755), ('prompt/bin/extra.so', 0o644),
                       ('prompt/bin/no-xwaylandXso', 0o755), ('w1/bin/agentd', 0o755)):
        (build / name).parent.mkdir(parents=True, exist_ok=True)
        (build / name).write_bytes(elf_bytes)
        (build / name).chmod(mode)
    (build / 'prompt/bin/notes.txt').write_text('not an ELF file\n')
    rows = scratch / 'uj-rows'
    rows.write_text('agentd\tw1\tbin/agentd\nx\tprompt\tbin/no-xwaylandXso\n')
    result = run(['sh', str(ROOT / 'tests/way-linkpolicy/unjudged.sh'), str(build), str(rows)])
    listed = result.stdout.split()
    expect('r2 F12: a non-executable ELF file no row names is listed',
           'prompt/bin/extra.so' in listed, result.stdout + result.stderr)
    expect('r2 F12: a name that matches a row only as a pattern is listed',
           'prompt/bin/no-xwayland.so' in listed, result.stdout + result.stderr)
    expect('r2 F12: files the rows name, and files that are not ELF, are not listed',
           result.returncode == 0 and
           sorted(listed) == ['prompt/bin/extra.so', 'prompt/bin/no-xwayland.so'],
           result.stdout + result.stderr)

# ------------------------------------------------------------------------------- round 3
# The loader's view and the check's must not differ (two mappings at one address, a tag that
# loads an object, a note not as the format writes it); and default deny: every shape not on
# tools/linkpolicy.shape is refused by name.

def round3_cases(scratch, build):
    policy = scratch / 'policy2'
    forbid = ['--forbid', str(ROOT)]
    good = build.dir / 'r2-good'
    static = build.build('r3-static', link='ld-static-pie')

    def loads(image):
        return [i for i in range(image.phnum) if image.phdr(i)[0] == 1]

    # Old-style dynamic tags (--disable-new-dtags: DT_RPATH, DT_BIND_NOW) are not what the
    # named toolchains emit for our recipes: refused by name.
    case(scratch, policy, 'r3: old-style dynamic tags are refused by name',
         build.build('r3-old-dtags', link_extra=['-Wl,--disable-new-dtags,-rpath,/usr/lib/test']),
         'plain-pie', 3, refused('the dynamic tag DT_BIND_NOW is not on the shape list'))

    # High 1: two loaded mappings at one address (the later one is what the loader leaves).
    image = Image(good)
    text, data_load = loads(image)[1], loads(image)[-1]
    fields = image.phdr(text)
    fields[3] = fields[4] = image.phdr(data_load)[3]
    image.set_phdr(text, fields)
    case(scratch, policy, 'r3 H1: two loaded segments mapped at one address are refused',
         image.save(scratch / 'r3-load-same-address'), 'plain-pie', 3,
         refused('two loaded segments overlap in memory'))
    image = Image(good)
    first, second = loads(image)[0], loads(image)[1]       # headers, then text (no notes)
    end = image.phdr(first)[3] + image.phdr(first)[6]
    fields = image.phdr(second)
    fields[3] = fields[4] = end + 16                    # same page, no byte in common
    image.set_phdr(second, fields)
    case(scratch, policy, 'r3 H1: two loaded segments that share a page are refused',
         image.save(scratch / 'r3-load-same-page'), 'plain-pie', 3,
         refused('two loaded segments overlap in memory'))

    # High 2: dynamic tags that load further objects, each naming a real string.
    for tag, name in ((0x7FFFFFFF, 'DT_FILTER'), (0x7FFFFFFD, 'DT_AUXILIARY'),
                      (0x6FFFFEFC, 'DT_AUDIT'), (0x6FFFFEFB, 'DT_DEPAUDIT')):
        image = Image(good)
        image.set_tag(tag, image.tag(1), after_end=True)   # the string DT_NEEDED names
        case(scratch, policy, f'r3 H2: {name} is refused by name',
             image.save(scratch / f'r3-tag-{name}'), 'plain-pie', 3,
             refused(f'the dynamic tag {name} is not on the shape list'))

    # High 3: notes and properties counted only as the format writes them. A note of two
    # properties (ISA and feature): under start files without the feature note (Debian's
    # glibc), the file of our own objects with its ISA level stated (built in round 2).
    image = Image(good if START_FILES_MARKED else build.dir / 'r2-own-isa')
    image.replace(struct.pack('<III', 4, 0x20, 5) + b'GNU\0', struct.pack('<III', 3, 0x20, 5)
                  + b'GNU\0')
    case(scratch, policy, 'r3 H3: a property note named GNU without its terminator is refused',
         image.save(scratch / 'r3-note-no-nul'), 'plain-pie', 3,
         refused('a note whose name is not one NUL-terminated string'))
    image = Image(good)
    image.replace(struct.pack('<IIII', 0xC0008002, 4, 1, 0), struct.pack('<IIII', 0xC0008002, 4,
                                                                         1, 0x41))
    case(scratch, policy, 'r3 H3: a property with padding that is not zero is refused',
         image.save(scratch / 'r3-property-padding'), 'plain-pie', 3,
         refused('a property with padding that is not zero'))
    image = Image(good)
    image.replace(struct.pack('<III', 4, 16, 1) + b'GNU\0', struct.pack('<III', 4, 16, 0x42)
                  + b'GNU\0')
    case(scratch, policy, 'r3 H3: a note of a type not on the shape list is refused by name',
         image.save(scratch / 'r3-note-unknown'), 'plain-pie', 3,
         refused('a note of type 0x42 owned by'))
    image = Image(good)
    image.replace(struct.pack('<III', 0xC0008002, 4, 1), struct.pack('<III', 0xC0008001, 4, 1))
    case(scratch, policy, 'r3 H3: a property of a type not on the shape list is refused',
         image.save(scratch / 'r3-property-unknown'), 'plain-pie', 3,
         refused('a property of type 0xc0008001 is not on the shape list'))

    # Medium: a second TLS segment (the static program's exception-frame header made one).
    image = Image(static)
    index = image.segment(0x6474E550)[0]
    fields = image.phdr(index)
    fields[0] = 7
    image.set_phdr(index, fields)
    case(scratch, policy, 'r3 M: two TLS segments are refused', image.save(scratch / 'r3-two-tls'),
         'plain-static', 3, refused('PT_TLS occurs 2 times; the shape list allows 1'))
    image = Image(good)
    index = image.segment(0x6474E550)[0]
    fields = image.phdr(index)
    fields[0] = 5                                       # PT_SHLIB
    image.set_phdr(index, fields)
    case(scratch, policy, 'r3 M: a program-header kind not on the shape list is refused by name',
         image.save(scratch / 'r3-segment-unknown'), 'plain-pie', 3,
         refused('a program header of kind PT_SHLIB is not on the shape list'))

    # Medium 4: a version need of another namespace where the row needs no library version.
    image = Image(good)
    image.replace(b'libc.so.6\0', b'libx.so.6\0')
    image.replace(b'GLIBC_2.', b'XLIBC_2.')
    case(scratch, policy, 'r3 M4: any version need fails where the row needs no library version',
         image.save(scratch / 'r3-version-other'), 'nolibc', 1, failed_only('glibc'), forbid)


def shape_cases(scratch):
    """The shape list is strictly parsed."""
    def refused_list(name, text, why):
        path = scratch / 'shape-case'
        path.write_text(text)
        result = run([sys.executable, '-I', str(CHECK), '--shape', str(path), '--check'])
        expect(f'r3 shape list: {name}: refused', result.returncode == 2 and why in result.stderr,
               f'exit {result.returncode}: {result.stderr[-300:]}')
    good = 'segment PT_LOAD 0x1 4 host debian\n'
    refused_list('an unknown kind of line', good + 'section .text 0x1 1 host\n', 'not a segment')
    refused_list('a field missing', good + 'tag DT_NEEDED 0x1 host\n', 'not a segment')
    refused_list('a value given twice', good + 'segment PT_LOAD2 0x1 4 host\n', 'given twice')
    refused_list('a count of 0', good + 'tag DT_NEEDED 0x1 0 host\n', 'count below 1')
    refused_list('an unknown seen word', good + 'tag DT_NEEDED 0x1 1 elsewhere\n', '"seen"')
    refused_list('a value that is not a number', good + 'tag DT_NEEDED one 1 host\n',
                 'not a number')
    result = run([sys.executable, '-I', str(CHECK), '--check'])
    expect('r3 shape list: the tracked list is well formed', result.returncode == 0, result.stderr)


def measured_cases(scratch):
    """Medium 5: the measurement's judgement says "held" only when every target row held."""
    one = scratch / 'policy-one'
    one.write_text(cet_rows(ROWS2).split('[clash-row]')[0])
    good = scratch / 'built' / 'r2-good'
    for label, source, want, words in (
            ('every row held', good, 0, 'every target row held'),
            ('a GCC 14 row with its macro table', scratch / 'r2-gcc14', 0, 'every target row held'),
            ('a GCC 14 row without its macro table', scratch / 'r2-gcc14-no-table', 1,
             '1 row(s) fail their target'),
            ('a row that fails', scratch / 'r2-no-pie-flag', 1, '1 row(s) fail their target'),
            ('a row not built', None, 1, 'fail their target')):
        results = scratch / f'measured-{want}-{label.split()[-1]}'
        (results / 'out' / 'image').mkdir(parents=True, exist_ok=True)
        if source is not None:
            (results / 'out' / 'image' / 'x').write_bytes(source.read_bytes())
        result = run(['sh', str(ROOT / 'tests/way-linkpolicy/measured.sh'), str(results),
                      str(results / 'verdicts'), str(one)])
        last = result.stdout.rstrip().split('\n')[-1]
        expect(f'r3 M5: measured, {label}: status {want}',
               result.returncode == want and words in last, f'exit {result.returncode}: {last}')


def agentic_archive_cases(scratch):
    """Low 6: one output folder used for two modes of the agentic recipe: the archive each mode
    links holds the objects of that mode alone."""
    out = scratch / 'agentic-modes'
    kernel = os.environ.get('WL_KERNEL_SRC', str(ROOT / 'linux'))
    env = dict(os.environ, WL_AGENTIC_OUT=str(out), WL_AGENTIC_SCRATCH=str(out) + '-scratch',
               WL_KERNEL_SRC=kernel)
    for mode in ('kernel', 'plain'):
        result = run(['sh', str(ROOT / 'services/agentic/build.sh'), mode], env=env)
        if result.returncode:
            expect(f'r3 L6: the agentic recipe builds in {mode} mode', False, result.stderr[-300:])
            return
    members = run(['ar', 't', str(out / 'libagentic-plain.a')])
    names = members.stdout.split()
    expect('r3 L6: after a kernel build in the same folder, the plain archive holds no kernel '
           'object', members.returncode == 0 and names and
           not any(n.endswith('_kernel.o') for n in names), members.stdout + members.stderr)

def write_manifest(scratch):
    with open(scratch / 'manifest.tsv', 'w') as handle:
        for row in MANIFEST:
            handle.write('\t'.join(row) + '\n')

def main():
    global CHECK
    limit_core()
    args = sys.argv[1:]
    if args[:1] == ['--check']:
        # Another version of the check, for comparing verdicts on the same cases.
        CHECK = Path(args[1]).resolve()
        args = args[2:]
    scratch = Path(args[0]).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    policy = scratch / 'policy'
    policy.write_text(cet_rows(ROWS) + OWN_ROW)
    print(f'note: the C library start files carry the IBT and shadow-stack note: '
          f'{"yes" if START_FILES_MARKED else "no (rows linked with them require no cet)"}')
    build = Builder(scratch)
    rule_cases(scratch, policy, build)
    crafted_cases(scratch, policy, build.dir / 'good')
    policy_cases(scratch)
    tool_cases(scratch)
    round2_cases(scratch, build)
    policy_cases2(scratch)
    makefile_cases(scratch)
    readonly_cases(scratch)
    unjudged_cases(scratch)
    round3_cases(scratch, build)
    shape_cases(scratch)
    measured_cases(scratch)
    agentic_archive_cases(scratch)
    write_manifest(scratch)
    expect('no check ended other than by a verdict or a refusal (no traceback)', not TRACEBACKS,
           '; '.join(TRACEBACKS[:3]))
    failed = results.count(False)
    print(f'way-linkpolicy cases: {len(results)} run, {failed} failed')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
