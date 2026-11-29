#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fetch exact Debian source bytes through the already pinned snapshot indexes.

Only the pinned Sources.xz files and files named by their SHA-256 stanzas are requested.
The service is contacted serially. A response is bounded by its signed expected size,
and an incomplete or different response never becomes a cached source file.
"""
import argparse
import hashlib
import importlib.util
import lzma
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import zlib
from urllib import error, parse, request

spec = importlib.util.spec_from_file_location('check_sources', Path(__file__).with_name('check-sources.py'))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
HOST = 'snapshot.debian.org'
LIMIT = 12 * 1024 ** 3


class SameHost(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        snapshot_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = request.build_opener(request.ProxyHandler({}), SameHost())


def snapshot_url(value):
    url = parse.urlparse(value)
    check.require(url.scheme == 'https' and url.hostname == HOST and url.port is None and
                  url.username is None and url.password is None and not url.fragment,
                  'snapshot host')


def cache_path(cache, target):
    check.require(cache.is_dir() and not cache.is_symlink(), 'cache directory')
    relative = target.relative_to(cache)
    check.name(relative.as_posix())
    parent = cache
    for part in relative.parts[:-1]:
        parent = parent / part
        parent.mkdir(exist_ok=True)
        check.require(stat.S_ISDIR(parent.lstat().st_mode), 'cache path kind')


def fetch(url, target, proof, cache=Path('local/downloads/debian-sources'), limit=None):
    """Proof is (size, sha256) or (None, sha256) with limit; cache only verified bytes."""
    snapshot_url(url)
    cache_path(cache, target)
    expected_size, expected_sha = proof
    check.require(isinstance(expected_sha, str) and check.HEX.fullmatch(expected_sha),
                  'source response digest')
    if expected_size is None:
        check.require(isinstance(limit, int) and limit > 0, 'source response size')
        bound = limit
    else:
        check.require(isinstance(expected_size, int) and expected_size >= 0, 'source response size')
        bound = expected_size
    if target.exists() or target.is_symlink():
        actual = check.digest(target, bound)
        check.require(actual == proof if expected_size is not None else actual[1] == expected_sha,
                      'cached source digest')
        return False
    with tempfile.NamedTemporaryFile(dir=target.parent) as temporary:
        h, size = hashlib.sha256(), 0
        # Allow a minute of setup, then at least 256 KiB/s for the pinned size.
        deadline = time.monotonic() + 60 + bound / 262144
        req = request.Request(url, headers={'User-Agent': 'waylinux-source-bundle/1'})
        with OPENER.open(req, timeout=45) as response:
            snapshot_url(response.geturl())
            while True:
                check.require(time.monotonic() <= deadline, 'source response time')
                block = response.read1(min(65536, bound + 1 - size))
                check.require(time.monotonic() <= deadline, 'source response time')
                if not block:
                    break
                size += len(block)
                check.require(size <= bound, 'source response size')
                h.update(block)
                temporary.write(block)
        check.require((size, h.hexdigest()) == proof if expected_size is not None
                      else h.hexdigest() == expected_sha, 'source response digest')
        check.require(time.monotonic() <= deadline, 'source response time')
        temporary.flush()
        os.chmod(temporary.name, 0o644)
        os.link(temporary.name, target)
    return True


def inrelease_path(folder, snapshot, key):
    archive, suite = key.split('/', 1)
    label = 'snapshot.debian.org_archive_' + archive.replace('/', '_') + '_' + snapshot + \
            '_dists_' + suite + '_InRelease'
    return folder / label


def plan(root_tar, inrelease_dir, cache, pin_file, extras=(), vars_present=False,
         indexes_only=False, offline=False, companion=None, own=None):
    if own is None:
        own = check.own_packages(Path(__file__).resolve().parents[1] /
                                 'image/packages/debian/own.list')
    snapshot, pins = check.pins(pin_file)
    sources, origin, expected_indexes = {}, {}, {}
    newly_fetched, new_bytes = 0, 0
    for key, (import_time, inrelease_sha) in sorted(pins.items()):
        signed = inrelease_path(inrelease_dir, snapshot, key)
        signed_data = check.small(signed, 300000)
        check.require(hashlib.sha256(signed_data).hexdigest() == inrelease_sha,
                      'pinned InRelease')
        checks = check.inrelease(signed_data)
        index_path = 'main/source/Sources.xz'
        check.require(index_path in checks, 'pinned Sources index')
        archive, suite = key.split('/', 1)
        label = key.replace('/', '_')
        cached = cache / 'indexes' / (label + '-' + checks[index_path][1][:16] + '-Sources.xz')
        legacy = cache / 'indexes' / (label + '-Sources.xz')
        if not cached.exists() and legacy.is_file() and not legacy.is_symlink():
            if legacy.stat().st_size == checks[index_path][0] and \
                    check.digest(legacy, checks[index_path][0]) == checks[index_path]:
                cache_path(cache, cached)
                os.link(legacy, cached)
        url = 'https://' + HOST + '/archive/' + archive + '/' + import_time + \
              '/dists/' + suite + '/' + index_path
        if offline:
            check.require(cached.is_file() and not cached.is_symlink(),
                          'offline Sources index')
            check.require(check.digest(cached, checks[index_path][0]) == checks[index_path],
                          'offline Sources index')
        elif fetch(url, cached, checks[index_path], cache):
            newly_fetched += 1
            new_bytes += checks[index_path][0]
        expected_indexes[key] = (signed, cached)
        for item in check.stanzas(check.xz(cached), check.MAX_ENTRIES):
            pair = (item.get('Package'), item.get('Version'))
            check.require(all(pair) and all(check.ATOM.fullmatch(x) for x in pair),
                          'Sources key')
            files = check.source_files(item)
            if pair in sources:
                old = {path.rsplit('/', 1)[1]: proof for path, proof in
                       check.source_files(sources[pair]).items()}
                new = {path.rsplit('/', 1)[1]: proof for path, proof in files.items()}
                check.require(old == new, 'Sources duplicate')
            else:
                sources[pair], origin[pair] = item, (archive, import_time)
    selected, _ = check.image_tar(root_tar)
    check.require('var/lib/dpkg/status' in selected, 'image status')
    installed, needed = check.closure(selected['var/lib/dpkg/status'], None, sources,
                                      selected.get('etc/way/guest-built', b''), vars_present,
                                      own=own, companion=companion)
    for text in extras:
        check.require('=' in text, 'extra source')
        package, version = text.split('=', 1)
        pair = (package, version)
        check.require(all(check.ATOM.fullmatch(x) for x in pair) and pair in sources,
                      'extra source stanza')
        needed.setdefault(pair, set()).add('explicit')
    files = {}
    for pair in sorted(needed):
        archive, import_time = origin[pair]
        for path, proof in check.source_files(sources[pair]).items():
            if path in files:
                check.require(files[path][0] == proof, 'source file collision')
            else:
                files[path] = (proof, archive, import_time)
    total = sum(proof[0] for proof, _, _ in files.values())
    check.require(total <= LIMIT, 'source estimate exceeds 12 GiB')
    if not indexes_only and not offline:
        for path, (proof, archive, import_time) in sorted(files.items()):
            url = 'https://' + HOST + '/archive/' + archive + '/' + import_time + '/' + \
                  parse.quote(path, safe='/')
            if fetch(url, cache / path, proof, cache):
                newly_fetched += 1
                new_bytes += proof[0]
    return {'installed': installed, 'needed': needed, 'files': files,
            'sources': sources, 'indexes': expected_indexes, 'snapshot': snapshot,
            'estimate': total, 'fetched': newly_fetched, 'fetched_bytes': new_bytes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-tar', type=Path, required=True)
    parser.add_argument('--inrelease-dir', type=Path, required=True)
    parser.add_argument('--cache', type=Path, default=Path('local/downloads/debian-sources'))
    parser.add_argument('--pins', type=Path, default=Path('tools/instance/debian/archive-pins'))
    parser.add_argument('--extra-source', action='append', default=[])
    parser.add_argument('--vars', action='store_true')
    parser.add_argument('--companion')
    parser.add_argument('--own', type=Path,
                        default=Path(__file__).resolve().parents[1] /
                        'image/packages/debian/own.list')
    parser.add_argument('--plan-only', action='store_true')
    args = parser.parse_args()
    try:
        check.require(args.cache.resolve() == Path('local/downloads/debian-sources').resolve(),
                      'cache location')
        args.cache.mkdir(parents=True, exist_ok=True)
        companion = tuple(args.companion.split('=', 1)) if args.companion and '=' in args.companion else None
        check.require(not args.companion or companion and
                      all(check.ATOM.fullmatch(x) for x in companion), 'companion source')
        result = plan(args.root_tar, args.inrelease_dir, args.cache, args.pins,
                      args.extra_source, args.vars, args.plan_only, companion=companion,
                      own=check.own_packages(args.own))
    except (check.Refusal, OSError, UnicodeError, ValueError, error.URLError,
            MemoryError, RecursionError,
            lzma.LZMAError, zlib.error, subprocess.TimeoutExpired,
            TimeoutError, EOFError, AttributeError, KeyError, TypeError) as failure:
        print(f'fetch-debian-sources: refused: {failure}', file=sys.stderr)
        return 1
    print('fetch-debian-sources: installed={installed} source_pairs={pairs} files={files} '
          'estimate_bytes={estimate} fetched_files={fetched} fetched_bytes={fetched_bytes}'.format(
              installed=len(result['installed']), pairs=len(result['needed']),
              files=len(result['files']), estimate=result['estimate'],
              fetched=result['fetched'], fetched_bytes=result['fetched_bytes']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
