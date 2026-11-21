#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of tools/linkpolicy.py: every rule has a file that fails it, every bound a file
that is refused, and the policy parser refuses each malformed policy.

  python3 -I tests/way-linkpolicy/cases.py SCRATCH

Files that fail a rule are built here with the build machine's compiler and the flag set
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
    if 'Traceback' in result.stderr or result.returncode not in (0, 1, 3):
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
    # name, the build's changes, the rule that must be the one to fail, the row
    cases = [
        ('lazy binding', dict(link_extra=['-Wl,-z,lazy']), 'bind-now', 'good-pie'),
        ('no read-only relocations', dict(link_extra=['-Wl,-z,norelro']), 'relro', 'good-pie'),
        ('an executable stack', dict(link_extra=['-Wl,-z,execstack']), 'stack', 'good-pie'),
        ('a run path', dict(link_extra=['-Wl,-rpath,/opt/lib']), 'runpath', 'good-pie'),
        ('an old-style run path', dict(link_extra=['-Wl,--disable-new-dtags,-rpath,/opt/lib']),
         'runpath', 'good-pie'),
        ('an extra library', dict(link_extra=['-Wl,--no-as-needed', '-lm']), 'needed',
         'good-pie'),
        ('another loader', dict(link_extra=['-Wl,--dynamic-linker=/lib/ld-other.so.1']),
         'loader', 'good-pie'),
        ('no build id', dict(link_extra=['-Wl,--build-id=none']), 'build-id', 'good-pie'),
        ('no control-flow marking', dict(compile_extra=['-fcf-protection=none']), 'cet',
         'good-pie'),
        ('no stack protector', dict(compile_extra=['-fno-stack-protector']), 'stack-protector',
         'good-pie'),
        ('fortification at level 2', dict(compile_extra=['-U_FORTIFY_SOURCE',
                                                         '-D_FORTIFY_SOURCE=2']),
         'fortify', 'good-pie'),
        ('no fortification', dict(compile_extra=['-U_FORTIFY_SOURCE']), 'fortify', 'good-pie'),
        ('the build path embedded', dict(remap=False), 'build-path', 'good-pie'),
        ('compressed debug information', dict(compile_extra=['-gz']),
         ('build-path', 'stack-protector', 'fortify'), 'good-pie'),
        ('a dynamic file where the row is static', {}, ('kind', 'loader', 'needed'),
         'good-static'),
        ('a fixed address where the row is static PIE',
         dict(link='ld-static', compile_extra=['-fno-pie']), 'kind', 'good-static'),
        ('a version above the ceiling', {}, 'glibc', 'ceiling'),
    ]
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
    # A compiler that writes no fortification level into its records (GCC 14): the records
    # rewritten so that no setting is recognised. The checked calls the debug information
    # names are then the evidence; with those names scrubbed as well, none is left.
    data = bytearray(good.read_bytes())
    for token in (b'-U _FORTIFY_SOURCE', b'-D _FORTIFY_SOURCE=3'):
        at = data.find(token)
        while at >= 0:
            data[at:at + len(token)] = b'-' + b'x' * (len(token) - 1)
            at = data.find(token, at + 1)
    unstated = scratch / 'fortify-unstated'
    unstated.write_bytes(bytes(data))
    result = judge(policy, 'good-pie', unstated, *forbid)
    expect('no level recorded, checked calls named: fortify holds', result.returncode == 0,
           result.stdout[-400:])
    for name in set(re.findall(rb'__(?:builtin___)?\w+?_chk(?=\0)', bytes(data))):
        if not name.startswith(b'__stack_chk'):
            at = data.find(name + b'\0')
            while at >= 0:
                data[at:at + len(name)] = b'_' * len(name)
                at = data.find(name + b'\0', at + 1)
    scrubbed = scratch / 'fortify-unshown'
    scrubbed.write_bytes(bytes(data))
    result = judge(policy, 'good-pie', scrubbed, *forbid)
    expect('no level recorded, no checked call named: fortify fails',
           failed_rules(result) == ['fortify'], result.stdout[-400:])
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
    judged('128 program headers, at the bound', elf([stack] * 128))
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
    note_at = 64 + 56 * 2
    refused('a note beyond its segment',
            elf([stack, (4, 4, note_at, 0, 0, len(note), len(note), 4)], body=note),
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


def main():
    limit_core()
    scratch = Path(sys.argv[1]).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    policy = scratch / 'policy'
    policy.write_text(ROWS)
    build = Builder(scratch)
    rule_cases(scratch, policy, build)
    crafted_cases(scratch, policy, build.dir / 'good')
    policy_cases(scratch)
    tool_cases(scratch)
    expect('no check ended other than by a verdict or a refusal (no traceback)', not TRACEBACKS,
           '; '.join(TRACEBACKS[:3]))
    failed = results.count(False)
    print(f'way-linkpolicy cases: {len(results)} run, {failed} failed')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
