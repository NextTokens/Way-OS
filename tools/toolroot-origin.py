#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Say, for each file, whether its bytes are a pinned Debian package's.

Usage: python3 tools/toolroot-origin.py <file>...
One line per file:
  <file>: debian <package> <version> <arch> deb-sha256=<digest>
      the file (by physical path) lies in the selected tool root (WL_TOOLROOT as env.sh resolves
      it; default local/toolroot-debian), in the part a MANIFEST describes (the host part, or
      guest/, kernel-rust/, host-run/, host-loader/), and its bytes equal that member of the
      .deb whose SHA-256 the MANIFEST records (the archive file in the verified download cache,
      local/downloads/debian-toolroot, digest checked again here). A link member is followed
      to the regular member it names.
  <file>: debian <package> <version> <arch> deb-sha256=<digest> rewritten-for=<location>
      the same, for a file tools/fetch-toolroot.py rewrote to the root's own loader
      (host-loader/SEALED lists it): its bytes equal that member's with the same rewrite
      applied again for the location SEALED records (tools/toolroot-loader.py).
  <file>: bytecode cpython-313 of <source>, debian <package> <version> <arch> deb-sha256=<digest>
      a .pyc that tools/fetch-toolroot.py compiled from a pinned source of the section: the
      section's MANIFEST records it ("bytecode <file> cpython-313 <sha256>") with these bytes,
      it is CPython 3.13 unchecked-hash bytecode whose source hash is that of <source> beside
      it, <source> itself is a pinned member (the line above), and the section's own pinned
      python3.13 compiles <source> to these same bytes again (tools/toolroot-bytecode.py
      --verify, the fetch's compile in memory): the payload is checked, not only its digest.
  <file>: link-pin of <target>, debian <package> <version> <arch> deb-sha256=<digest>, content <what>
      a file or folder tools/fetch-toolroot.py put where a package carries a link with the
      absolute target <target>: the section's MANIFEST records it ("link-pin <file> <target>
      <sha256|folder>") with these bytes, the package named is the one whose link ends up at
      that path, and the bytes are what the fetch's rule gives, derived again from the debs:
      <what> is "<source> of debian <package> <version> <arch> deb-sha256=<digest>" (the
      section's own file at <target>, links followed as if the section were /), "empty" (no
      package of the section carries <target>: under /etc, or /dev/null) or "empty folder".
      A packaged absolute link is never followed otherwise.
  <file>: generated empty-zip, the ZIP landmark of host-run's python3.13
      the empty zip archive tools/fetch-toolroot.py writes at host-run/usr/lib/python313.zip
      (python_zip_landmark): the section's MANIFEST records it ("generated <file> empty-zip
      <sha256>") with these bytes, and they are the 22 bytes of an empty archive.
  <file>: machine | <reason>
      anything else (outside the tool root, no package carries it, or the bytes differ).
Exit status 0 only when every file is debian.

What it checks is what tools/fetch-toolroot.py verified: the .deb's digest comes from the
pinned snapshot's signed indexes. Debian strips the .comment section that
tools/helper-origin.sh reads, so this is the origin check for the tool root's own programs.
"""
import _imp
import hashlib
import io
import lzma
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
PARTS = ('host-run', 'kernel-rust', 'guest', 'host-loader', '')
BYTECODE_RECORD, BYTECODE_TAG = 'bytecode', 'cpython-313'
LINK_PIN_RECORD, LINK_PIN_FOLDER = 'link-pin', 'folder'
GENERATED_RECORD, EMPTY_ZIP_TAG, PYTHON_ZIP_LANDMARK = 'generated', 'empty-zip', 'usr/lib/python313.zip'
EMPTY_ZIP = b'PK\x05\x06' + b'\0' * 18
NOT_PACKAGES = (BYTECODE_RECORD, LINK_PIN_RECORD, GENERATED_RECORD)
# tools/fetch-toolroot.py's rule for a target no package of the section carries: an empty file.
LINK_PIN_EMPTY_UNDER, LINK_PIN_EMPTY_EXACT = ('/etc/',), ('/dev/null',)
LINK_HOPS = 40
EMPTY_SHA256 = hashlib.sha256(b'').hexdigest()
MAGIC_313 = (3571).to_bytes(2, 'little') + b'\r\n'  # CPython 3.13's bytecode magic


def _load_loader():
    import importlib.util
    spec = importlib.util.spec_from_file_location('toolroot_loader', HERE / 'toolroot-loader.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


host_loader = _load_loader()


def selected_root():
    value = os.environ.get('WL_TOOLROOT') or str(REPO / 'local/toolroot-debian')
    path = Path(value)
    if not path.is_absolute():
        path = REPO / path
    return path.resolve()


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def ar_members(data):
    if data[:8] != b'!<arch>\n':
        raise ValueError('not a Debian archive')
    offset, members = 8, {}
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        name = header[:16].decode('ascii').strip().rstrip('/')
        size = int(header[48:58].decode('ascii').strip())
        members[name] = data[offset + 60:offset + 60 + size]
        offset += 60 + size + (size & 1)
    return members


def data_tar(deb):
    members = ar_members(deb.read_bytes())
    for name, body in members.items():
        if name.startswith('data.tar'):
            if name.endswith('.xz'):
                body = lzma.decompress(body)
            elif name.endswith('.zst'):
                try:
                    from compression import zstd  # Python 3.14 and later
                except ImportError:  # Debian 13's Python 3.13: the shared stand-in, on the path only now
                    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools/py313'))
                    from compression import zstd
                body = zstd.decompress(body)
            elif name.endswith('.gz'):
                import gzip
                body = gzip.decompress(body)
            elif name != 'data.tar':
                raise ValueError(f'unknown data member {name}')
            return tarfile.open(fileobj=io.BytesIO(body), mode='r:')
    raise ValueError('no data member')


def find_deb(cache, package, version, arch, digest):
    plain = version.split(':', 1)[-1]
    for deb in cache.glob(f'pool/**/{package}_{plain}_{arch}.deb'):
        if deb.is_file() and not deb.is_symlink() and sha256(deb) == digest:
            return deb
    return None


def origin(file, root, cache, tars):
    try:
        physical = Path(file).resolve(strict=True)
    except OSError as error:
        return False, f'machine | cannot resolve: {error.strerror}'
    if not physical.is_file():
        return False, 'machine | not a regular file'
    try:
        rel = physical.relative_to(root)
    except ValueError:
        return False, f'machine | outside the selected tool root {root}'
    if 'sealed' not in tars:
        try:
            tars['sealed'] = host_loader.read_sealed(root)
        except (OSError, ValueError, host_loader.Refusal):
            tars['sealed'] = (None, {})
    location, sealed = tars['sealed']
    for part in PARTS:
        if part and not str(rel).startswith(part + '/'):
            continue
        base = root / part if part else root
        inner = physical.relative_to(base)
        manifest = base / 'MANIFEST'
        if not manifest.is_file():
            continue
        want = sha256(physical)
        rows = [line.split() for line in manifest.read_text(encoding='ascii').splitlines()]
        if inner.parent.name == '__pycache__' and inner.suffix == '.pyc':
            return bytecode_origin(physical, base, inner, want, rows, root, cache, tars)
        pins = [row for row in rows if row[0] == LINK_PIN_RECORD and row[1] == str(inner)]
        if pins:
            return pin_origin(base, inner, want, pins[0], rows, cache, tars)
        if [GENERATED_RECORD, str(inner), EMPTY_ZIP_TAG, want] in rows:
            if part == 'host-run' and str(inner) == PYTHON_ZIP_LANDMARK and want == hashlib.sha256(EMPTY_ZIP).hexdigest():
                return True, "generated empty-zip, the ZIP landmark of host-run's python3.13"
            return False, 'machine | not the empty zip archive the fetch writes there'
        if any(row[0] == GENERATED_RECORD and row[1] == str(inner) for row in rows):
            return False, 'machine | a generated file that its MANIFEST row does not record with these bytes'
        for package, version, arch, digest in rows:
            if package in NOT_PACKAGES:
                continue
            key = (package, version, arch, digest)
            if key not in tars:
                deb = find_deb(cache, package, version, arch, digest)
                tars[key] = data_tar(deb) if deb else None
            tar = tars[key]
            if tar is None:
                continue
            names = (f'./{inner}', str(inner))
            for name in names:
                try:
                    member = tar.getmember(name)
                except KeyError:
                    continue
                hops = 0
                while member.issym() or member.islnk():
                    hops += 1
                    if hops > 40:
                        member = None
                        break
                    target = member.linkname
                    if member.issym() and target.startswith('/'):
                        member = None  # the machine's file: only a link-pin row stands for it
                        break
                    if member.issym():
                        target = os.path.normpath(os.path.join(os.path.dirname(member.name), target))
                    try:
                        member = tar.getmember(target if target.startswith('./') else './' + target.lstrip('/'))
                    except KeyError:
                        member = None
                        break
                if member is None or not member.isfile():
                    continue
                data = tar.extractfile(member).read()
                if hashlib.sha256(data).hexdigest() == want:
                    return True, f'debian {package} {version} {arch} deb-sha256={digest}'
                record = sealed.get(str(rel))
                if record and record == (want, hashlib.sha256(data).hexdigest()):
                    rewritten = host_loader.expected(data, str(rel), location)
                    if rewritten is not None and hashlib.sha256(rewritten).hexdigest() == want:
                        return True, (f'debian {package} {version} {arch} deb-sha256={digest} '
                                      f'rewritten-for={location}')
        if part:
            break
    return False, 'machine | no pinned package of the tool root carries these bytes'


def section_members(base, rows, cache, tars):
    """{path: (row, tar, member)} of the section's packages as the fetch unpacks them (sorted by
    package name, a later member replacing an earlier one at the same path), folders included;
    None when a deb of a package row is not in the verified cache. Once per run."""
    key = ('members', str(base))
    if key not in tars:
        final = {}
        for row in sorted((r for r in rows if r[0] not in NOT_PACKAGES), key=lambda r: r[0]):
            package, version, arch, digest = row
            deb = find_deb(cache, package, version, arch, digest)
            if deb is None:
                final = None
                break
            tar = data_tar(deb)
            for member in tar.getmembers():
                name = member.name[2:] if member.name.startswith('./') else member.name
                if name.rstrip('/'):
                    final[name.rstrip('/')] = (row, tar, member)
        tars[key] = final
    return tars[key]


def pinned_content(final, target):
    """What tools/fetch-toolroot.py's pin_outside_links() puts for a link to <target> (absolute),
    from the section's members: (bytes, None, entry) for the section's regular file, (None,
    'folder', entry) for its empty folder, (b'', None, None) for an absent target the rule allows;
    None when the fetch refuses it."""
    pending = [part for part in reversed(target.split('/')) if part not in ('', '.')]
    done, hops = [], 0
    while pending:
        part = pending.pop()
        if part == '..':
            if not done:
                return None
            done.pop()
            continue
        entry = final.get('/'.join(done + [part]))
        if entry is not None and entry[2].issym():
            hops += 1
            if hops > LINK_HOPS:
                return None
            link = entry[2].linkname
            if link.startswith('/'):
                done = []
            pending.extend(p for p in reversed(link.split('/')) if p not in ('', '.'))
            continue
        done.append(part)
    rel = '/'.join(done)
    entry = final.get(rel) if rel else None
    if entry is None:
        # Judged by the path the target resolves to, as the fetch does.
        if ('/' + rel).startswith(LINK_PIN_EMPTY_UNDER) or '/' + rel in LINK_PIN_EMPTY_EXACT:
            return b'', None, None
        return None
    row, tar, member = entry
    if member.islnk():
        hard = member.linkname[2:] if member.linkname.startswith('./') else member.linkname
        member = final[hard][2] if hard in final else None
        if member is None:
            return None
    if member.isfile():
        return tar.extractfile(member).read(), None, (rel, row)
    if member.isdir() and not any(name.startswith(rel + '/') for name in final):
        return None, LINK_PIN_FOLDER, (rel, row)
    return None


def pin_origin(base, inner, want, pin, rows, cache, tars):
    """The origin line of a file the fetch put in place of a packaged absolute link."""
    if len(pin) != 4 or pin[3] != want:
        return False, 'machine | a pinned link\'s file that its MANIFEST row does not record with these bytes'
    final = section_members(base, rows, cache, tars)
    if final is None:
        return False, 'machine | a package of its section is not in the verified download cache'
    entry = final.get(str(inner))
    if entry is None or not entry[2].issym() or entry[2].linkname != pin[2]:
        return False, f'machine | no package of its section carries the link {inner} -> {pin[2]}'
    (package, version, arch, digest), _tar, _member = entry
    content = pinned_content(final, pin[2])
    if content is None or content[0] is None or hashlib.sha256(content[0]).hexdigest() != want:
        return False, f'machine | not the content the fetch gives for a link to {pin[2]}'
    what = 'empty' if content[2] is None else (
        f'{content[2][0]} of debian {" ".join(content[2][1][:3])} deb-sha256={content[2][1][3]}')
    return True, (f'link-pin of {pin[2]}, debian {package} {version} {arch} deb-sha256={digest}, '
                  f'content {what}')


def bytecode_origin(physical, base, inner, want, rows, root, cache, tars):
    """The origin line of a .pyc the fetch compiled (see the usage above)."""
    if [BYTECODE_RECORD, str(inner), BYTECODE_TAG, want] not in rows:
        return False, 'machine | bytecode that the section\'s MANIFEST does not record'
    data = physical.read_bytes()
    stem = inner.name[:-len(f'.{BYTECODE_TAG}.pyc')] if inner.name.endswith(f'.{BYTECODE_TAG}.pyc') else ''
    source = physical.parent.parent / f'{stem}.py'
    # PEP 552 header: magic, flags (1 = hash-based, not checked against the source), source hash.
    if not stem or len(data) < 16 or data[:4] != MAGIC_313:
        return False, 'machine | not CPython 3.13 bytecode'
    if int.from_bytes(data[4:8], 'little') != 1:
        return False, 'machine | not unchecked-hash bytecode'
    if source.is_symlink() or not source.is_file():
        return False, f'machine | no regular source {source.name} beside its __pycache__'
    if _imp.source_hash(int.from_bytes(data[:4], 'little'), source.read_bytes()) != data[8:16]:
        return False, f'machine | bytecode of another source than {source.name}'
    ok, line = origin(str(source), root, cache, tars)
    if not ok:
        return False, f'machine | its source {source.name} is not pinned: {line}'
    again = recompiled(base, rows, root, cache, tars)
    if again.get(str(inner)) != want:
        return False, (f'machine | {again["-"]}' if '-' in again else
                       'machine | its pinned source does not compile to these bytes')
    return True, f'bytecode {BYTECODE_TAG} of {source.relative_to(base)}, {line}'


def recompiled(base, rows, root, cache, tars):
    """{pyc: sha256} of every bytecode row of the section's MANIFEST, compiled again in memory
    by the section's python3.13 (once per run); {'-': reason} when that cannot be done. The
    interpreter, its loader and its C library must be the root's pinned files first."""
    key = ('recompiled', str(base))
    if key in tars:
        return tars[key]
    libs = base / 'usr/lib/x86_64-linux-gnu'
    loader, python = libs / 'ld-linux-x86-64.so.2', base / 'usr/bin/python3.13'
    for needed in (loader, libs / 'libc.so.6', python):
        ok, line = origin(str(needed), root, cache, tars)
        if not ok or needed.is_symlink():
            tars[key] = {'-': f'cannot recompile: {needed.name} is not pinned ({line})'}
            return tars[key]
    rels = [row[1] for row in rows if row[0] == BYTECODE_RECORD]
    with tempfile.TemporaryDirectory(prefix='toolroot-origin-') as empty:
        try:
            run = subprocess.run(
                [str(loader), '--inhibit-cache', '--library-path', str(libs), '--argv0', str(python),
                 str(python), '-P', '-s', '-S', '-B', '-X', f'pycache_prefix={empty}',
                 str(HERE / 'toolroot-bytecode.py'), '--verify', str(base), *rels],
                env={'PYTHONHASHSEED': '0'}, cwd=str(base), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=600, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            tars[key] = {'-': f'cannot recompile: {error}'}
            return tars[key]
    if run.returncode != 0:
        tars[key] = {'-': 'cannot recompile: ' + run.stderr.decode(errors='replace').strip()[-200:]}
        return tars[key]
    tars[key] = dict(line.split(' ', 1) for line in run.stdout.decode('ascii').splitlines())
    return tars[key]


def main(argv):
    if not argv:
        print('usage: toolroot-origin.py <file>...', file=sys.stderr)
        return 2
    root = selected_root()
    cache = REPO / 'local/downloads/debian-toolroot'
    status, tars = 0, {}
    for file in argv:
        ok, line = origin(file, root, cache, tars)
        print(f'{file}: {line}')
        status |= 0 if ok else 1
    return status


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
