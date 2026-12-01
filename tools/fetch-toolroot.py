#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fetch and unpack the Debian host tool root from pinned snapshot indexes.

Every InRelease file, Packages.xz index and .deb archive is fetched and verified
through tools/fetch-debian-sources.py and tools/check-sources.py (one verifier).
Nothing is installed on the host and local/toolroot is never written.
"""
import argparse
from functools import cmp_to_key
import hashlib
import importlib.util
import lzma
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import subprocess
import sys
import time
import zlib
from urllib import error, parse

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
MULTIARCH = 'x86_64-linux-gnu'
PKG_NAME = re.compile(r'^[a-z0-9][a-z0-9+.-]+$')
DEBS_LIMIT = 2 * 1024 ** 3
INRELEASE_LIMIT = 300000
TRANSIENT_HTTP = {429, 500, 502, 503, 504}
# The fetcher's refusal of a body slower than its bound (tools/fetch-debian-sources.py: a minute of
# setup, then 256 KiB/s for the pinned size): the snapshot service's speed varies by the minute.
SLOW_BODY = 'source response time'
# The pauses before the second, third and fourth attempt (fetch_verified).
RETRY_PAUSES = (2, 5, 10)
# The verified fetcher's limit for one attempt (tools/fetch-debian-sources.py fetch(): its deadline is
# a minute of setup, then 256 KiB/s for the pinned size or the given limit) and its opener's socket
# timeout. Not changed here: tests/way-tools/toolroot_test.py FetchRetryTest reads both in the source.
FETCH_SETUP, FETCH_RATE, READ_TIMEOUT = 60, 262144, 45
GUEST_SECTION = '[guest]'
GUEST_DIR = 'guest'
KERNEL_RUST_SECTION = '[kernel-rust]'
KERNEL_RUST_DIR = 'kernel-rust'
HOST_RUN_SECTION = '[host-run]'
HOST_RUN_DIR = 'host-run'
HOST_LOADER_SECTION = '[host-loader]'
# The [host-run] section's Python trees, compiled at fetch time (compile_bytecode); their
# bytecode is recorded in host-run/MANIFEST as "bytecode <file> cpython-313 <sha256>".
BYTECODE_TREES = ('usr/lib/python3.13', 'usr/lib/python3/dist-packages')
BYTECODE_RECORD = 'bytecode'
BYTECODE_TAG = 'cpython-313'
# QEMU's built-in folders (its firmware path, data folder and module folder), as Debian builds
# it. QEMU moves them all under <the folder of its executable>/qemu-bundle when that folder
# exists; run through the section's loader, that executable is the loader, in
# usr/lib/<multiarch>. make_qemu_bundle() makes the folder there, so QEMU searches the
# section's folders and never the machine's.
QEMU_BUILTIN_FOLDERS = ('usr/share/qemu', 'usr/share/seabios', 'usr/lib/ipxe/qemu',
                        f'usr/lib/{MULTIARCH}/qemu')
# A link a package carries with an absolute target names the machine's file, not the section's
# (usr/lib/ssl/openssl.cnf -> /etc/ssl/openssl.cnf, host-run's usr/lib/python3.13/sitecustomize.py
# -> /etc/python3.13/sitecustomize.py): pin_outside_links() replaces each by the section's own
# content and records it in the section's MANIFEST as "link-pin <file> <target> <sha256|folder>".
LINK_PIN_RECORD = 'link-pin'
LINK_PIN_FOLDER = 'folder'
# The absolute targets a section may lack, each replaced by an EMPTY file: a file under /etc that
# no package of the section carries (the machine's configuration: an empty one is the root's), and
# /dev/null (systemd's mask; an empty unit file is masked too).
LINK_PIN_EMPTY_UNDER = ('/etc/',)
LINK_PIN_EMPTY_EXACT = ('/dev/null',)
LINK_HOPS = 40
# Python 3.13 finds its prefix by searching up from its executable's folder for the ZIP landmark
# lib/python313.zip (then for lib/python3.13/os.py): from host-run/usr/bin that search went on
# past the root to the machine's folders above it (a lib/python313.zip in one of them would have
# made that folder the interpreter's prefix). python_zip_landmark() puts an EMPTY zip archive at
# host-run/usr/lib/python313.zip, where the search ends at the prefix it finds today; sys.path
# already names that file. Recorded as "generated <file> empty-zip <sha256>".
GENERATED_RECORD = 'generated'
PYTHON_ZIP_LANDMARK = 'usr/lib/python313.zip'
EMPTY_ZIP_TAG = 'empty-zip'
EMPTY_ZIP = b'PK\x05\x06' + b'\0' * 18
QEMU_BUNDLE_NOTE = (
    'Made by tools/fetch-toolroot.py, not by a Debian package. QEMU, run through this\n'
    'section\'s loader, finds this folder beside its executable and moves every built-in folder\n'
    'of its own under it: each entry links into this section, or is an empty folder when the\n'
    'section has none, so QEMU never searches the machine\'s folders.\n')


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fetcher = load('fetch_debian_sources', 'fetch-debian-sources.py')
check = fetcher.check
host_loader = load('toolroot_loader', 'toolroot-loader.py')
HOST_LOADER_DIR = host_loader.SECTION_DIR


def _char_order(ch):
    if ch == '~':
        return -1
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _compare_part(left, right):
    i = j = 0
    nl, nr = len(left), len(right)
    while i < nl or j < nr:
        while i < nl or j < nr:
            lc = left[i] if i < nl and not left[i].isdigit() else None
            rc = right[j] if j < nr and not right[j].isdigit() else None
            if lc is None and rc is None:
                break
            if lc is None:
                return 1 if rc == '~' else -1
            if rc is None:
                return -1 if lc == '~' else 1
            if lc != rc:
                return -1 if _char_order(lc) < _char_order(rc) else 1
            i += 1
            j += 1
        li = i
        while i < nl and left[i].isdigit():
            i += 1
        rj = j
        while j < nr and right[j].isdigit():
            j += 1
        ln = int(left[li:i]) if i > li else 0
        rn = int(right[rj:j]) if j > rj else 0
        if ln != rn:
            return -1 if ln < rn else 1
    return 0


def compare_versions(left, right):
    """Compare two Debian version strings per Debian Policy 5.6.12."""
    def split(ver):
        if ':' in ver:
            ep, rest = ver.split(':', 1)
            epoch = int(ep)
        else:
            epoch, rest = 0, ver
        if '-' in rest:
            upstream, revision = rest.rsplit('-', 1)
        else:
            upstream, revision = rest, ''
        return epoch, upstream, revision

    le, lu, lr = split(left)
    re_, ru, rr = split(right)
    if le != re_:
        return -1 if le < re_ else 1
    cmp_u = _compare_part(lu, ru)
    if cmp_u:
        return cmp_u
    return _compare_part(lr, rr)


def read_package_parts(path):
    """Read tracked package names (no versions, no duplicates within a section).

    Names before any section line are the host tool root's. Names after the line '[guest]'
    are the guest runtime's: shared libraries and programs that only test guests run,
    unpacked under <root>/guest so that no host program finds them through env.sh. Names
    after the line '[kernel-rust]' are the compiler of the kernel's Rust sources on this
    machine (Debian's rustc-web and cargo-web, whose files have the same paths as the default
    rustc's), unpacked under <root>/kernel-rust, also off env.sh's paths. Names after the
    line '[host-run]' are host programs that run on this machine through their OWN Debian
    loader and C library (tools/toolroot-run.sh): the program, every library it loads and
    libc6, unpacked under <root>/host-run, off env.sh's paths, so neither the machine's
    loader nor its libraries are ever used for them. Names after the line '[host-loader]'
    are the loader, the C library and every other library that the host section's and the
    kernel-rust section's programs load and those sections do not carry, unpacked under
    <root>/host-loader, off env.sh's paths (they would shadow the machine's own for the
    machine's programs there); the programs of both sections are rewritten to that loader
    and those folders (tools/toolroot-loader.py). Each section at most once, none empty.
    Returns {'host': [...], 'guest': [...], 'kernel-rust': [...], 'host-run': [...],
    'host-loader': [...]}.
    """
    raw = check.small(path, 65536).decode('utf-8')
    sections = {GUEST_SECTION: 'guest', KERNEL_RUST_SECTION: 'kernel-rust',
                HOST_RUN_SECTION: 'host-run', HOST_LOADER_SECTION: 'host-loader'}
    parts, current, seen = {'host': []}, 'host', set()
    for line in raw.splitlines():
        text = line.split('#', 1)[0].strip()
        if not text:
            continue
        if text in sections:
            current = sections[text]
            check.require(current not in parts, f'second {text} section')
            parts[current], seen = [], set()
            continue
        check.require(PKG_NAME.fullmatch(text) is not None, f'invalid package name: {text}')
        check.require(text not in seen, f'duplicate package name: {text}')
        seen.add(text)
        parts[current].append(text)
    check.require(bool(parts['host']), 'empty package list')
    for marker, name in sections.items():
        check.require(name not in parts or bool(parts[name]), f'empty {marker} section')
        parts.setdefault(name, [])
    # A [host-loader] package also in a section it serves would be two copies of one library
    # on one run path.
    for name in ('host', 'kernel-rust'):
        both = sorted(set(parts['host-loader']) & set(parts[name]))
        check.require(not both, f'in [host-loader] and in the {name} section: {" ".join(both)}')
    return parts


def read_package_sections(path):
    """The host tool root's and the guest runtime's package names (read_package_parts)."""
    parts = read_package_parts(path)
    return parts['host'], parts['guest']


def read_package_list(path):
    """The host tool root's package names (the part before '[guest]')."""
    return read_package_sections(path)[0]


def transient(failure):
    """Whether a failed attempt may be tried again: a transient HTTP status, a body slower than the
    fetcher's bound, or a connection that timed out. A wrong size or digest, a refused URL or any
    other refusal is never retried."""
    if isinstance(failure, error.HTTPError):
        return failure.code in TRANSIENT_HTTP
    if isinstance(failure, check.Refusal):
        return str(failure) == SLOW_BODY
    if isinstance(failure, error.URLError):
        return isinstance(failure.reason, TimeoutError)
    return isinstance(failure, TimeoutError)


def attempt_limit(bound):
    """The fetcher's deadline for one attempt at a file of at most `bound` bytes, in seconds."""
    return FETCH_SETUP + bound / FETCH_RATE


def retry_budget(bound):
    """The wall-clock budget of a whole fetch_verified call: every attempt's limit, the pauses, and
    two socket read timeouts (one for the reads of earlier attempts that end past their deadlines,
    one for the last attempt's own)."""
    return (len(RETRY_PAUSES) + 1) * attempt_limit(bound) + sum(RETRY_PAUSES) + 2 * READ_TIMEOUT


def fetch_verified(url, target, proof, cache, limit=None):
    """Call the single verified snapshot fetcher, at most four times, trying again only after a
    transient failure (transient()) and only within an overall wall-clock budget (retry_budget()).

    The budget, measured from the first attempt's start, is 4 * (60 + S / 262144) + 17 + 90 seconds
    for a file of S bytes. No NEW attempt starts past it: before the pause, and again after it (a
    late wake), a retry goes ahead only when its modelled worst case, its limit (attempt_limit())
    plus one socket read timeout, still ends within the budget; otherwise the fetch is refused with
    the number of attempts and the time they took. That model holds once the body is being read:
    the fetcher checks its deadline before and after each read, never during one, and a read that
    is blocked when the deadline passes ends within READ_TIMEOUT. It does not hold for the opening
    exchange (connect, TLS, the header lines), which the fetcher (tools/fetch-debian-sources.py
    fetch()) does not hold to its deadline or to this budget: each of its operations is bounded
    only by the READ_TIMEOUT socket timeout. So an attempt that started within the budget can end
    past it while it is still opening; nothing here stops it then.

    Each attempt is the whole verified fetch: the fetcher writes a private temporary file and links
    it into the cache only when its size and digest match, so a refused attempt leaves nothing."""
    started = time.monotonic()
    for attempt in range(len(RETRY_PAUSES) + 1):
        try:
            return fetcher.fetch(url, target, proof, cache, limit=limit)
        except (error.URLError, check.Refusal, TimeoutError) as failure:
            if not transient(failure):
                raise
            elapsed = time.monotonic() - started
            bound = proof[0] if proof[0] is not None else limit
            budget = retry_budget(bound)
            worst = attempt_limit(bound) + READ_TIMEOUT

            def tried(seconds):
                return f'{attempt + 1} attempt{"s" if attempt else ""} in {seconds:.0f} s'

            def past_budget(seconds):
                return check.Refusal(f'{failure} ({tried(seconds)}; another could take {worst:.0f} s '
                                     f'more, past the budget of {budget:.0f} s)')
            if attempt == len(RETRY_PAUSES):
                raise check.Refusal(f'{failure} ({tried(elapsed)}, the most it tries)') from failure
            pause = RETRY_PAUSES[attempt]
            if elapsed + pause + worst > budget:
                raise past_budget(elapsed) from failure
            print(f'fetch-toolroot: {target.name}: {failure} ({tried(elapsed)}); trying again in '
                  f'{pause} s', file=sys.stderr)
            time.sleep(pause)
            # A late wake: the next attempt starts only if its worst case still fits.
            woke = time.monotonic() - started
            if woke + worst > budget:
                raise past_budget(woke) from failure
    raise AssertionError('unreachable')


def load_indexes(cache, pin_file, offline=False):
    """Fetch/verify pinned InRelease and main Packages.xz indexes and collect binaries."""
    snapshot, pins = check.pins(pin_file)
    binaries = {}
    fetched_files, fetched_bytes = 0, 0
    for key, (import_time, inrelease_sha) in sorted(pins.items()):
        archive, suite = key.split('/', 1)
        label = key.replace('/', '_')
        inr_target = cache / 'indexes' / f'{label}-{inrelease_sha[:16]}-InRelease'
        inr_url = f'https://{fetcher.HOST}/archive/{archive}/{import_time}/dists/{suite}/InRelease'
        if offline:
            check.require(inr_target.is_file() and not inr_target.is_symlink(),
                          'offline InRelease index')
            check.require(check.digest(inr_target, INRELEASE_LIMIT)[1] == inrelease_sha,
                          'offline InRelease digest')
        elif fetch_verified(inr_url, inr_target, (None, inrelease_sha), cache, limit=INRELEASE_LIMIT):
            fetched_files += 1
            fetched_bytes += inr_target.lstat().st_size
        signed = check.small(inr_target, INRELEASE_LIMIT)
        check.require(hashlib.sha256(signed).hexdigest() == inrelease_sha, 'pinned InRelease')
        checks = check.inrelease(signed)
        for index_path in ('main/binary-amd64/Packages.xz', 'main/binary-all/Packages.xz'):
            check.require(index_path in checks, f'pinned {index_path}')
            proof = checks[index_path]
            idx_target = cache / 'indexes' / (label + '-' + proof[1][:16] + '-' + index_path.replace('/', '-'))
            idx_url = f'https://{fetcher.HOST}/archive/{archive}/{import_time}/dists/{suite}/{index_path}'
            if offline:
                check.require(idx_target.is_file() and not idx_target.is_symlink(),
                              'offline Packages index')
                check.require(check.digest(idx_target, proof[0]) == proof,
                              'offline Packages digest')
            elif fetch_verified(idx_url, idx_target, proof, cache):
                fetched_files += 1
                fetched_bytes += proof[0]
            for item in check.stanzas(check.xz(idx_target), check.MAX_ENTRIES):
                pkg = item.get('Package')
                ver = item.get('Version')
                arch = item.get('Architecture')
                filename = item.get('Filename', '')
                size_text = item.get('Size', '')
                sha = item.get('SHA256', '')
                check.require(all((pkg, ver, arch)) and check.ATOM.fullmatch(pkg) and
                              check.ATOM.fullmatch(ver), 'binary index key')
                if arch not in ('amd64', 'all'):
                    continue
                check.name(filename)
                check.require(filename.startswith(('pool/main/', 'pool/updates/main/')),
                              'binary package component')
                check.require(size_text.isdigit() and check.HEX.fullmatch(sha),
                              'binary package digest')
                size = int(size_text)
                record = (archive, import_time, filename, size, sha)
                triple = (pkg, ver, arch)
                if triple in binaries:
                    old = binaries[triple]
                    check.require((old[2].rsplit('/', 1)[-1], old[3], old[4]) ==
                                  (filename.rsplit('/', 1)[-1], size, sha),
                                  'duplicate binary package')
                else:
                    binaries[triple] = record
    return snapshot, binaries, fetched_files, fetched_bytes


def resolve_packages(names, binaries, total_size=0):
    """Select the highest pinned version for each requested package name."""
    by_name = {}
    for (pkg, ver, arch), record in binaries.items():
        by_name.setdefault(pkg, []).append((ver, arch, record))

    def _order(left, right):
        cmp_v = compare_versions(left[0], right[0])
        if cmp_v:
            return cmp_v
        # Prefer amd64 over all if both carry the exact same version.
        if left[1] != right[1]:
            return 1 if left[1] == 'amd64' else -1
        return 0

    resolved = []
    for pkg in names:
        candidates = by_name.get(pkg)
        check.require(bool(candidates), f'package absent from pinned indexes: {pkg}')
        ver, arch, (archive, import_time, filename, size, sha) = max(
            candidates, key=cmp_to_key(_order))
        total_size += size
        check.require(total_size <= DEBS_LIMIT, 'toolroot download size exceeds limit')
        resolved.append({
            'package': pkg,
            'version': ver,
            'arch': arch,
            'archive': archive,
            'import_time': import_time,
            'filename': filename,
            'size': size,
            'sha256': sha,
        })
    return resolved, total_size


def verify_destination(dest, repo):
    """Refuse to write into any symlink or into the shared local/toolroot."""
    check.require(not dest.is_symlink(), 'destination is a symlink')
    forbidden = (repo / 'local/toolroot').resolve()
    dest_resolved = dest.parent.resolve() / dest.name
    check.require(dest_resolved != forbidden and dest != repo / 'local/toolroot',
                  'refused: will not write into shared local/toolroot')
    if dest.exists():
        check.require(stat.S_ISDIR(dest.lstat().st_mode), 'destination is not a directory')
    return dest_resolved


def make_qemu_bundle(run_dir):
    """Make <run_dir>/usr/lib/<multiarch>/qemu-bundle when the section carries a QEMU program."""
    if not any((run_dir / 'usr/bin' / name).is_file() for name in ('qemu-img', 'qemu-system-x86_64')):
        return None
    bundle = run_dir / 'usr/lib' / MULTIARCH / 'qemu-bundle'
    check.require(not bundle.exists() and not bundle.is_symlink(), 'a package already made qemu-bundle')
    bundle.mkdir(mode=0o755, parents=True)
    for rel in QEMU_BUILTIN_FOLDERS:
        target, entry = run_dir / rel, bundle / rel
        entry.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        if target.is_dir() and not target.is_symlink():
            os.symlink(os.path.relpath(target, entry.parent), entry)
        else:
            entry.mkdir(mode=0o755)
    (bundle / 'WAY-TOOLROOT').write_text(QEMU_BUNDLE_NOTE, encoding='ascii')
    return bundle


def stray_bytecode(tree):
    """Every entry of <tree> that is bytecode or a bytecode folder, by name and without following
    a link (a __pycache__ folder or link, a *.pyc or *.pyo file anywhere), relative to it, sorted."""
    found = []
    for here, dirs, files in os.walk(tree):
        dirs.sort()
        for name in dirs + files:
            if name == '__pycache__' or name.endswith(('.pyc', '.pyo')):
                found.append(os.path.relpath(os.path.join(here, name), tree))
    return sorted(found)


def resolve_inside(top, rel, anchor_absolute):
    """The components of <rel> under <top> with every link on its path followed, as the path
    would resolve if <top> were the file system's root (anchor_absolute: an absolute target starts
    again at <top>) or as it resolves in place (not anchor_absolute: an absolute target is refused).
    None when the path climbs above <top>, meets an absolute target it may not follow, or takes
    more than LINK_HOPS links. The last component need not exist."""
    pending = [part for part in reversed(rel.split('/')) if part not in ('', '.')]
    done, hops = [], 0
    while pending:
        part = pending.pop()
        if part == '..':
            if not done:
                return None
            done.pop()
            continue
        path = os.path.join(top, *done, part)
        if os.path.islink(path):
            hops += 1
            target = os.readlink(path)
            if hops > LINK_HOPS or (target.startswith('/') and not anchor_absolute):
                return None
            if target.startswith('/'):
                done = []
            pending.extend(p for p in reversed(target.split('/')) if p not in ('', '.'))
            continue
        done.append(part)
    return done


def pin_outside_links(section, label=''):
    """Replace every link of <section> whose target is absolute by the section's own content.

    Run on a section right after its packages are unpacked (and [host-run]'s bytecode compiled),
    before its MANIFEST is written. Each such target is looked up inside the section, links
    followed as on a machine where the section were /, all of them before any is replaced:
      - a regular file there (the package's own, e.g. its /etc conffile): a regular copy of its
        bytes and mode;
      - an EMPTY real folder there: an empty folder of its mode;
      - nothing there, for a target that resolves under LINK_PIN_EMPTY_UNDER or to one of
        LINK_PIN_EMPTY_EXACT: an empty regular file (0644);
    anything else (a folder with content, another kind of file, any other absolute target, a
    target that climbs out of the section) refuses the fetch. The new entry gets the link's
    modification time. Returns the MANIFEST lines "link-pin <file> <target> <sha256|folder>"
    (file relative to <section>), sorted."""
    found = []
    for here, dirs, files in os.walk(section):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(here, name)
            if os.path.islink(path) and os.readlink(path).startswith('/'):
                found.append(path)
    plans = []
    for path in sorted(found):
        rel, target = os.path.relpath(path, section), os.readlink(path)
        check.require(not any(ch.isspace() for ch in rel + target),
                      f'a link with white space in its name or target: {label}{rel}')
        parts = resolve_inside(section, target, True)
        source = os.path.join(section, *parts) if parts is not None else None
        if source is not None and os.path.lexists(source):
            st = os.lstat(source)
            if stat.S_ISREG(st.st_mode):
                with open(source, 'rb') as handle:
                    plans.append((path, rel, target, handle.read(), stat.S_IMODE(st.st_mode)))
            else:
                check.require(stat.S_ISDIR(st.st_mode) and not os.listdir(source),
                              f'the link {label}{rel} -> {target} names a folder with content or '
                              'another kind of file in its section: refused')
                plans.append((path, rel, target, None, stat.S_IMODE(st.st_mode)))
        else:
            # Judged by the path the target resolves to (/etc/../opt/x is not under /etc).
            where = '/' + '/'.join(parts) if parts is not None else None
            check.require(where is not None and (where.startswith(LINK_PIN_EMPTY_UNDER) or
                                                 where in LINK_PIN_EMPTY_EXACT),
                          f'the link {label}{rel} -> {target} leaves the root and its section '
                          'carries no such file: refused')
            plans.append((path, rel, target, b'', 0o644))
    lines = []
    for path, rel, target, data, mode in plans:
        mtime = os.lstat(path).st_mtime_ns
        os.unlink(path)
        if data is None:
            os.mkdir(path, mode)
            os.chmod(path, mode)
            content = LINK_PIN_FOLDER
        else:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'wb') as handle:
                handle.write(data)
            os.chmod(path, mode)
            content = hashlib.sha256(data).hexdigest()
        os.utime(path, ns=(mtime, mtime))
        lines.append(f'{LINK_PIN_RECORD} {rel} {target} {content}\n')
    return sorted(lines)


def links_leaving(top):
    """Every link under <top>, relative to it, that is absolute or resolves outside <top> (in
    place, every link on its way followed), sorted with its target."""
    bad = []
    for here, dirs, files in os.walk(top):
        dirs.sort()
        for name in dirs + files:
            path = os.path.join(here, name)
            if os.path.islink(path):
                rel = os.path.relpath(path, top)
                if resolve_inside(top, rel, False) is None:
                    bad.append(f'{rel} -> {os.readlink(path)}')
    return sorted(bad)


def python_zip_landmark(run_dir, packages):
    """Write the EMPTY zip archive <run_dir>/usr/lib/python313.zip when the section carries
    python3.13 (see PYTHON_ZIP_LANDMARK), with python3.13's modification time; refuse when a
    package ships that file. Returns the MANIFEST line "generated <file> empty-zip <sha256>"."""
    if 'python3.13' not in packages:
        return []
    python, landmark = run_dir / 'usr/bin/python3.13', run_dir / PYTHON_ZIP_LANDMARK
    check.require(python.is_file() and not python.is_symlink(), '[host-run] has no regular usr/bin/python3.13')
    check.require(landmark.parent.is_dir() and not landmark.parent.is_symlink() and not os.path.lexists(landmark),
                  f'{PYTHON_ZIP_LANDMARK}: no folder, or a package already ships it')
    descriptor = os.open(landmark, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as handle:
        handle.write(EMPTY_ZIP)
    os.chmod(landmark, 0o644)
    mtime = python.lstat().st_mtime_ns
    os.utime(landmark, ns=(mtime, mtime))
    return [f'{GENERATED_RECORD} {PYTHON_ZIP_LANDMARK} {EMPTY_ZIP_TAG} {hashlib.sha256(EMPTY_ZIP).hexdigest()}\n']


def section_bytecode(run_dir):
    """Every file under a __pycache__ folder of <run_dir>, relative to it, sorted."""
    found = []
    for here, dirs, files in os.walk(run_dir):
        dirs.sort()
        if os.path.basename(here) == '__pycache__':
            found.extend(os.path.relpath(os.path.join(here, name), run_dir) for name in files)
    return sorted(found)


def compile_bytecode(run_dir, packages):
    """Compile the [host-run] section's Python trees to bytecode with its own python3.13.

    Run before the section's MANIFEST is written, when the section carries python3.13: every
    regular .py file of usr/lib/python3.13 and usr/lib/python3/dist-packages gets its
    __pycache__/<name>.cpython-313.pyc (tools/toolroot-bytecode.py: UNCHECKED_HASH, sorted, one
    process, PYTHONHASHSEED=0, the same bytes on every fetch). The root is read-only once it is
    in service, so this is the only time its Python's bytecode is written. Returns the MANIFEST
    lines "bytecode <pyc> cpython-313 <sha256>", one per file, sorted; refuses a package that
    carries bytecode of its own, a failing compiler, and any file under __pycache__ the compiler
    did not report."""
    if 'python3.13' not in packages:
        return []
    check.require(not stray_bytecode(run_dir), 'a [host-run] package carries bytecode')
    libs = run_dir / 'usr/lib' / MULTIARCH
    loader, python = libs / 'ld-linux-x86-64.so.2', run_dir / 'usr/bin/python3.13'
    for path in (loader, python):
        check.require(path.is_file() and not path.is_symlink(),
                      f'[host-run] has no regular {path.relative_to(run_dir)} to compile with')
    trees = [tree for tree in BYTECODE_TREES if (run_dir / tree).is_dir() and
             not (run_dir / tree).is_symlink()]
    check.require(bool(trees), '[host-run] carries python3.13 but no Python folder')
    result = subprocess.run(
        [str(loader), '--inhibit-cache', '--library-path', str(libs), '--argv0', str(python),
         str(python), '-P', '-s', '-S', '-B', str(HERE / 'toolroot-bytecode.py'), str(run_dir),
         *trees],
        env={'PYTHONHASHSEED': '0'}, cwd=str(run_dir), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=600, check=False,
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE, (1, 1)))
    check.require(result.returncode == 0,
                  'compiling [host-run]\'s Python failed: '
                  f'{result.stderr.decode(errors="replace").strip()[-300:]}')
    reported = result.stdout.decode('ascii').splitlines()
    written = section_bytecode(run_dir)
    check.require(bool(written) and reported == written,
                  'the bytecode written is not the bytecode the compiler reported')
    lines = []
    for rel in written:
        path = run_dir / rel
        check.require(path.is_file() and not path.is_symlink() and ' ' not in rel and
                      rel.endswith('.cpython-313.pyc'), f'bytecode file {rel}')
        lines.append(f'{BYTECODE_RECORD} {rel} {BYTECODE_TAG} '
                     f'{hashlib.sha256(path.read_bytes()).hexdigest()}\n')
    return lines


def unpack_root(resolved, cache, dest, repo, guest_resolved=(), kernel_rust_resolved=(),
                host_run_resolved=(), host_loader_resolved=(), location=None):
    """Verify every cached .deb and unpack into a fresh directory atomically.

    The guest runtime's packages are unpacked under <root>/guest, the kernel Rust compiler's
    under <root>/kernel-rust, the own-loader host programs' under <root>/host-run, the host
    section's loader and libraries under <root>/host-loader, each with its own MANIFEST there.
    With a [host-loader] section, the host and kernel-rust programs are rewritten to that loader
    for a root at <location> (default: <dest>), and every library they need must be found in
    their run paths (tools/toolroot-loader.py), else nothing is installed. Every absolute link
    of every section is replaced by that section's own content (pin_outside_links, recorded in
    its MANIFEST), and a root in which any link still leads out of it is refused."""
    dest = verify_destination(dest, repo)
    location = str(dest) if location is None else location
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = dest.parent / f'.{dest.name}.staging-{os.getpid()}'
    if staging.exists() or staging.is_symlink():
        shutil.rmtree(staging)
    staging.mkdir(mode=0o755)

    def _limits():
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))

    def _unpack(items, target):
        lines = []
        for item in sorted(items, key=lambda x: x['package']):
            deb = cache / item['filename']
            proof = (item['size'], item['sha256'])
            check.require(check.digest(deb, item['size']) == proof,
                          f'cached deb digest: {item["package"]}')
            result = subprocess.run(['dpkg-deb', '-x', str(deb), str(target)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=120, check=False, preexec_fn=_limits)
            check.require(result.returncode == 0,
                          f'dpkg-deb failed for {item["package"]}: '
                          f'{result.stderr.decode(errors="replace").strip()[:200]}')
            lines.append(
                f"{item['package']} {item['version']} {item['arch']} {item['sha256']}\n")
        # The root's only bytecode is what compile_bytecode() writes and records: a package that
        # ships any (a .pyc or .pyo anywhere, a __pycache__ folder) is refused.
        stray = stray_bytecode(target)
        check.require(not stray, f'a package carries bytecode: {stray[0]}' if stray else '')
        return lines

    unpacked_bytes = 0
    try:
        manifest_lines = _unpack(resolved, staging)
        manifest_lines += pin_outside_links(staging)
        if guest_resolved:
            guest_dir = staging / GUEST_DIR
            check.require(not guest_dir.exists() and not guest_dir.is_symlink(),
                          f'a host package already made {GUEST_DIR}/')
            guest_dir.mkdir(mode=0o755)
            guest_lines = _unpack(guest_resolved, guest_dir)
            guest_lines += pin_outside_links(guest_dir, f'{GUEST_DIR}/')
            (guest_dir / 'MANIFEST').write_text(''.join(guest_lines), encoding='ascii')
            # The link view of a dynamic link (tools/toolroot-bin/cc, --sysroot=<root>): the
            # C library's linker script names /lib/<multiarch>/libc.so.6 and
            # /lib64/ld-linux-x86-64.so.2, which the linker reads inside the sysroot. These two
            # links lead there into the guest runtime; env.sh names no path under <root>/lib,
            # so no host program loads the guest's C library.
            for name, target in (('lib', GUEST_DIR + '/usr/lib'), ('lib64', GUEST_DIR + '/usr/lib64')):
                link = staging / name
                check.require(not link.exists() and not link.is_symlink(),
                              f'a host package already made {name}/')
                os.symlink(target, link)

        if kernel_rust_resolved:
            rust_dir = staging / KERNEL_RUST_DIR
            check.require(not rust_dir.exists() and not rust_dir.is_symlink(),
                          f'a host package already made {KERNEL_RUST_DIR}/')
            rust_dir.mkdir(mode=0o755)
            rust_lines = _unpack(kernel_rust_resolved, rust_dir)
            rust_lines += pin_outside_links(rust_dir, f'{KERNEL_RUST_DIR}/')
            (rust_dir / 'MANIFEST').write_text(''.join(rust_lines), encoding='ascii')

        if host_run_resolved:
            run_dir = staging / HOST_RUN_DIR
            check.require(not run_dir.exists() and not run_dir.is_symlink(),
                          f'a host package already made {HOST_RUN_DIR}/')
            run_dir.mkdir(mode=0o755)
            run_lines = _unpack(host_run_resolved, run_dir)
            # The ZIP landmark first: the compiling python3.13's own prefix search ends at it too.
            run_lines += python_zip_landmark(run_dir, [item['package'] for item in host_run_resolved])
            run_lines += compile_bytecode(run_dir, [item['package'] for item in host_run_resolved])
            run_lines += pin_outside_links(run_dir, f'{HOST_RUN_DIR}/')
            (run_dir / 'MANIFEST').write_text(''.join(run_lines), encoding='ascii')
            make_qemu_bundle(run_dir)

        sealed = []
        if host_loader_resolved:
            loader_dir = staging / HOST_LOADER_DIR
            check.require(not loader_dir.exists() and not loader_dir.is_symlink(),
                          f'a host package already made {HOST_LOADER_DIR}/')
            loader_dir.mkdir(mode=0o755)
            loader_lines = _unpack(host_loader_resolved, loader_dir)
            loader_lines += pin_outside_links(loader_dir, f'{HOST_LOADER_DIR}/')
            (loader_dir / 'MANIFEST').write_text(''.join(loader_lines), encoding='ascii')

        # pkg-config is the name Kbuild asks for.
        pkgconfig = staging / 'usr/bin/pkg-config'
        if not pkgconfig.exists() and not pkgconfig.is_symlink() and (staging / 'usr/bin/pkgconf').exists():
            os.symlink('pkgconf', pkgconfig)

        # Report any unresolved .so development links without rewriting them to host paths.
        lib_dir = staging / 'usr/lib' / MULTIARCH
        dangling = []
        if lib_dir.is_dir():
            for link in sorted(lib_dir.glob('*.so')):
                if link.is_symlink() and not link.exists():
                    dangling.append(f'{link.name} -> {os.readlink(link)}')

        (staging / 'MANIFEST').write_text(''.join(manifest_lines), encoding='ascii')

        if host_loader_resolved:
            try:
                sealed = host_loader.seal_tree(staging, location)
                host_loader.check_closure(staging, location)
            except host_loader.Refusal as refusal:
                raise check.Refusal(str(refusal)) from None

        # No link of any section leads out of the root: the absolute ones are pinned above, and a
        # relative one that climbs out of it (or takes more than LINK_HOPS links) refuses the fetch.
        leaving = links_leaving(staging)
        check.require(not leaving, f'a link leads out of the root (or takes more than {LINK_HOPS} '
                                   f'links): {leaving[0]}' if leaving else '')

        for root, _dirs, files in os.walk(staging):
            for fname in files:
                st = os.lstat(os.path.join(root, fname))
                if stat.S_ISREG(st.st_mode):
                    unpacked_bytes += st.st_size

        backup = None
        if dest.exists():
            backup = dest.parent / f'.{dest.name}.old-{os.getpid()}'
            if backup.exists():
                shutil.rmtree(backup)
            os.rename(dest, backup)
        try:
            os.rename(staging, dest)
        except OSError:
            if backup is not None and backup.exists() and not dest.exists():
                os.rename(backup, dest)
            raise
        if backup is not None and backup.exists():
            shutil.rmtree(backup)
        return unpacked_bytes, dangling, sealed
    except BaseException:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise


def run(packages_file, pin_file, cache, dest, repo, offline=False, plan_only=False, location=None):
    parts = read_package_parts(packages_file)
    names, guest_names = parts['host'], parts['guest']
    cache.mkdir(parents=True, exist_ok=True)
    snapshot, binaries, fetched_files, fetched_bytes = load_indexes(cache, pin_file, offline=offline)
    resolved, debs_bytes = resolve_packages(names, binaries)
    guest_resolved, debs_bytes = resolve_packages(guest_names, binaries, debs_bytes)
    kernel_rust_resolved, debs_bytes = resolve_packages(parts['kernel-rust'], binaries, debs_bytes)
    host_run_resolved, debs_bytes = resolve_packages(parts['host-run'], binaries, debs_bytes)
    host_loader_resolved, debs_bytes = resolve_packages(parts['host-loader'], binaries, debs_bytes)
    # Each archive file is fetched once, whichever sections name it.
    to_fetch, seen_files = [], set()
    for item in (resolved + guest_resolved + kernel_rust_resolved + host_run_resolved +
                 host_loader_resolved):
        if item['filename'] not in seen_files:
            seen_files.add(item['filename'])
            to_fetch.append(item)
    for item in to_fetch:
        target = cache / item['filename']
        proof = (item['size'], item['sha256'])
        if offline:
            check.require(target.is_file() and not target.is_symlink(),
                          f'offline deb absent: {item["package"]}')
            check.require(check.digest(target, item['size']) == proof,
                          f'offline deb digest: {item["package"]}')
        elif not plan_only:
            url = (f'https://{fetcher.HOST}/archive/{item["archive"]}/{item["import_time"]}/' +
                   parse.quote(item['filename'], safe='/'))
            if fetch_verified(url, target, proof, cache):
                fetched_files += 1
                fetched_bytes += item['size']
    unpacked_bytes, dangling, sealed = 0, [], []
    if not plan_only:
        unpacked_bytes, dangling, sealed = unpack_root(
            resolved, cache, dest, repo, guest_resolved, kernel_rust_resolved, host_run_resolved,
            host_loader_resolved, location)
    return {
        'snapshot': snapshot,
        'resolved': resolved,
        'guest_resolved': guest_resolved,
        'kernel_rust_resolved': kernel_rust_resolved,
        'host_run_resolved': host_run_resolved,
        'host_loader_resolved': host_loader_resolved,
        'sealed': sealed,
        'debs_bytes': debs_bytes,
        'unpacked_bytes': unpacked_bytes,
        'fetched_files': fetched_files,
        'fetched_bytes': fetched_bytes,
        'dangling': dangling,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--packages', type=Path, default=REPO / 'tools/toolroot-packages.list')
    parser.add_argument('--pins', type=Path, default=REPO / 'tools/instance/debian/archive-pins')
    parser.add_argument('--cache', type=Path, default=REPO / 'local/downloads/debian-toolroot')
    parser.add_argument('--root', type=Path, default=REPO / 'local/toolroot-debian')
    parser.add_argument('--final-root', type=Path, default=None,
                        help='the absolute path the root will have when it is used, which its '
                             'host programs name as their loader\'s (default: --root); for a root '
                             'fetched beside the one it will replace')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--plan-only', action='store_true')
    args = parser.parse_args()
    try:
        location = None
        if args.final_root is not None:
            location = str(args.final_root)
            host_loader.check_location(location)
        result = run(args.packages, args.pins, args.cache, args.root, REPO,
                     offline=args.offline, plan_only=args.plan_only, location=location)
    except host_loader.Refusal as failure:
        print(f'fetch-toolroot: refused: {failure}', file=sys.stderr)
        return 1
    except (check.Refusal, OSError, UnicodeError, ValueError, error.URLError,
            MemoryError, RecursionError, lzma.LZMAError, zlib.error,
            subprocess.TimeoutExpired, TimeoutError, EOFError, KeyError, TypeError) as failure:
        print(f'fetch-toolroot: refused: {failure}', file=sys.stderr)
        return 1
    for link in result['dangling']:
        print(f'fetch-toolroot: warning: dangling library link {link}', file=sys.stderr)
    print('fetch-toolroot: snapshot={snapshot} packages={count} guest_packages={guest} '
          'kernel_rust_packages={kernel_rust} host_run_packages={host_run} '
          'host_loader_packages={host_loader} sealed_files={sealed} debs_bytes={debs} '
          'unpacked_bytes={unpacked} fetched_files={fetched} fetched_bytes={fetched_bytes} '
          'root={root}'.format(
              snapshot=result['snapshot'], count=len(result['resolved']),
              guest=len(result['guest_resolved']),
              kernel_rust=len(result['kernel_rust_resolved']),
              host_run=len(result['host_run_resolved']),
              host_loader=len(result['host_loader_resolved']), sealed=len(result['sealed']),
              debs=result['debs_bytes'], unpacked=result['unpacked_bytes'],
              fetched=result['fetched_files'], fetched_bytes=result['fetched_bytes'],
              root=args.root))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
