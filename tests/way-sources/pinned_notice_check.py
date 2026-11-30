#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the shipped notice index against the pinned W22 bundle, without a VM."""
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import types
from unittest import mock
import argparse


ROOT = Path(__file__).resolve().parents[2]
CODE_ROOT = ROOT
PIN_DIR = 'tests/way-sources/pins/'
INDEX = PIN_DIR + 'SOURCES-INDEX.tsv'
INSTALLED = PIN_DIR + 'installed.tsv'
NOTICES = PIN_DIR + 'notices.tar.zst'
TSV = 'image/debian/THIRD-PARTY-NOTICES.tsv'
PREVIEW = 'image/packages/debian/preview.list'
OWN = 'image/packages/debian/own.list'
ARCHIVE = 'tools/instance/debian/archive-pins'
BOOT_PACKAGES = 'image/debian/boot-packages.txt'
PIN_FILE = PIN_DIR + 'pins.json'

# Exact signed bundle members and the image inputs from which that bundle was built.
# A package or archive change requires a new offline bundle and a reviewed fixture update.
PINNED = (INDEX, INSTALLED, NOTICES, PREVIEW, OWN, ARCHIVE, BOOT_PACKAGES)

spec = importlib.util.spec_from_file_location('w22_check_sources', ROOT / 'tools/check-sources.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

# The notice renderer needs no raster methods. Keep its svg import inert so this
# check runs with the project tool root, whose Python has no Pillow dependency.
with mock.patch.dict(sys.modules, {'svg': types.ModuleType('svg')}):
    spec = importlib.util.spec_from_file_location('w22_brand', ROOT / 'brand/brand.py')
    brand = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(brand)


def pins():
    values = json.loads((ROOT / PIN_FILE).read_text())
    check.require(set(values) == set(PINNED) and
                  all(isinstance(value, str) and check.HEX.fullmatch(value)
                      for value in values.values()), 'W22 pinned digest file')
    return values


def brand_values():
    # The tracked file, rather than a caller's optional build override, is
    # what the host fixture promises to match.
    with mock.patch.dict(os.environ, {'WL_HOME_URL': ''}):
        return brand.conf(ROOT / 'brand/brand.conf', base='debian')


def brand_notices(installed, notices, values=None):
    values = values or brand_values()
    for pkg, kind in (('waylinux-brand', 'brand'), ('waylinux-base-files', 'base-files')):
        key = 'copyright/' + pkg
        expected = brand.copyright_text(values, kind, 'debian').encode()
        check.require(installed.get(pkg, {}).get('Version') == values['IMAGE_VERSION'] and
                      notices.get(key) == expected,
                      'W22 brand copyright changed: rebuild bundle and run --refresh')


def signed_bundle(bundle, signers):
    """Use the preview reader's signature and asset phase before fixture inputs."""
    env = dict(os.environ, TMPDIR=str(CODE_ROOT / 'local/tmp'))
    result = subprocess.run(
        ['sh', str(CODE_ROOT / 'tools/preview/verify-sources'), '--only',
         'SOURCES-INDEX.tsv', str(bundle / 'SOURCES-MANIFEST'), str(signers)],
        capture_output=True, env=env, timeout=120)
    lines = result.stdout.splitlines()
    if result.returncode != 2 or not lines or not lines[-1].startswith(
            b'verify-sources: PARTIAL the signature and 1 of '):
        details = result.stderr.splitlines() or lines
        finding = details[-1].decode('utf-8', 'replace') if details else 'no verdict'
        raise check.Refusal('W22 refresh signed bundle refused: ' + finding)


def rows(data, header, finding):
    try:
        parsed = list(csv.reader(io.StringIO(data.decode('utf-8')), delimiter='\t'))
    except UnicodeError as error:
        raise check.Refusal(finding) from error
    check.require(parsed and parsed[0] == header and
                  all(len(row) == len(header) for row in parsed[1:]), finding)
    return parsed[1:]


def listed(data, kind):
    names = set()
    for line in data.decode('utf-8').splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        parts = line.split()
        check.require(1 <= len(parts) <= 2, 'W22 package list format')
        if len(parts) == 1 or parts[1] == kind:
            check.require(parts[0] not in names, 'W22 duplicate listed package')
            names.add(parts[0])
    return names


def prove(overrides=None):
    """Return (installed, source-only) after running check-sources.notice_index."""
    overrides = overrides or {}

    def read(rel):
        return overrides[rel] if rel in overrides else (ROOT / rel).read_bytes()

    inputs = {rel: read(rel) for rel in PINNED}
    for rel, digest in pins().items():
        check.require(hashlib.sha256(inputs[rel]).hexdigest() == digest,
                      'W22 pinned input changed: ' + rel)

    installed = {}
    for pkg, version, source, source_ver in rows(
            inputs[INSTALLED], ['binary_pkg', 'binary_ver', 'source_pkg', 'source_ver'],
            'W22 installed fixture'):
        check.require(pkg not in installed, 'W22 installed fixture duplicate')
        installed[pkg] = {'Package': pkg, 'Version': version,
                          'Source': f'{source} ({source_ver})'}
    own = listed(inputs[OWN], 'standard')
    preview = listed(inputs[PREVIEW], 'standard')
    check.require(set(installed) == own | preview and not own & preview,
                  'W22 image package list differs from pinned installed set')

    needed, indexed_installed = {}, set()
    index_header = ['kind', 'binary_pkg', 'binary_ver', 'source_pkg', 'source_ver',
                    'shard', 'path', 'bytes', 'sha256']
    for kind, pkg, version, source, source_ver, *_proof in rows(
            inputs[INDEX], index_header, 'W22 source index fixture'):
        pair = (source, source_ver)
        needed.setdefault(pair, set()).add(kind)
        if kind == 'installed':
            check.require(pkg in installed and pkg not in own and
                          version == installed[pkg]['Version'] and
                          pair == check.source_of(installed[pkg]),
                          'W22 source index installed row')
            indexed_installed.add(pkg)
        else:
            check.require(pkg == version == '-' and kind in
                          ('Built-Using', 'Static-Built-Using', 'guest-built', 'companion'),
                          'W22 source index kind')
    check.require(indexed_installed == set(installed) - own,
                  'W22 source index installed set')

    notices = check.notice_bytes(ROOT / NOTICES)
    brand_notices(installed, notices)
    selected = {}
    for pkg in installed:
        key = 'copyright/' + pkg
        check.require(key in notices, 'W22 pinned copyright absent')
        selected['usr/share/doc/' + pkg + '/copyright'] = notices[key]
    extra = {pair for pair, reasons in needed.items() if 'installed' not in reasons}
    expected_extra = {'extra-notices/' + name + '_' + version + '/copyright'
                      for name, version in extra}
    check.require({key for key in notices if key.startswith('extra-notices/')} == expected_extra,
                  'W22 pinned extra notices differ from source index')
    check.notice_index(read(TSV), installed, needed, selected, {}, notices)
    return len(installed), len(extra)


def refresh(bundle, root_tar, signers, dry_run=False):
    """Derive the host fixtures from a complete offline bundle and its image root."""
    signed_bundle(bundle, signers)
    archive_pins = check.pins(ROOT / ARCHIVE)
    fields, _assets = check.manifest(bundle, expected_pins=archive_pins)
    selected, links = check.image_tar(root_tar)
    items = check.stanzas(selected['var/lib/dpkg/status'], 10000)
    installed = {item['Package']: item for item in items
                 if item.get('Status') == 'install ok installed'}
    check.require(len(installed) == len(items), 'W22 refresh installed packages')
    own = listed((ROOT / OWN).read_bytes(), 'standard')
    preview = listed((ROOT / PREVIEW).read_bytes(), 'standard')
    check.require(set(installed) == own | preview and not own & preview,
                  'W22 refresh package lists: rebuild image and bundle')
    check.image_records(selected, fields, archive_pins[1], installed, own)

    source_index = (bundle / 'SOURCES-INDEX.tsv').read_bytes()
    needed, indexed_installed = {}, set()
    index_header = ['kind', 'binary_pkg', 'binary_ver', 'source_pkg', 'source_ver',
                    'shard', 'path', 'bytes', 'sha256']
    for kind, pkg, version, source, source_ver, *_ in rows(
            source_index, index_header, 'W22 refresh source index'):
        pair = (source, source_ver)
        needed.setdefault(pair, set()).add(kind)
        if kind == 'installed':
            check.require(pkg in installed and pkg not in own and
                          version == installed[pkg]['Version'] and
                          pair == check.source_of(installed[pkg]),
                          'W22 refresh source index installed row')
            indexed_installed.add(pkg)
        else:
            check.require(pkg == version == '-' and kind in
                          ('Built-Using', 'Static-Built-Using', 'guest-built', 'companion'),
                          'W22 refresh source index kind')
    check.require(indexed_installed == set(installed) - own,
                  'W22 refresh source index installed set')
    companions = [pair for pair, reasons in needed.items() if 'companion' in reasons]
    check.require(len(companions) <= 1, 'W22 refresh companion source index')
    checked_installed, checked_needed = check.closure(
        selected['var/lib/dpkg/status'], None, {pair: {} for pair in needed},
        selected.get('etc/way/guest-built', b''), bool(companions), own,
        companions[0] if companions else None)
    check.require(checked_installed == installed and checked_needed == needed,
                  'W22 refresh source index closure')

    notices_path = bundle / fields['notices']
    notices = check.notice_bytes(notices_path)
    brand_notices(installed, notices)
    installed_data = ('binary_pkg\tbinary_ver\tsource_pkg\tsource_ver\n' + ''.join(
        f'{pkg}\t{installed[pkg]["Version"]}\t{check.source_of(installed[pkg])[0]}'
        f'\t{check.source_of(installed[pkg])[1]}\n' for pkg in sorted(installed))).encode()
    notice_rows = ['kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\t'
                   'copyright_path\tcopyright_sha256\n']
    for pkg in sorted(installed):
        source, source_ver = check.source_of(installed[pkg])
        path = '/usr/share/doc/' + pkg + '/copyright'
        member = check.copyright_for(pkg, selected, links)
        check.require(notices.get('copyright/' + pkg) == member,
                      'W22 refresh image and bundle copyright differ: ' + pkg)
        notice_rows.append('\t'.join(('installed', pkg, installed[pkg]['Version'],
                                      source, source_ver, path,
                                      hashlib.sha256(member).hexdigest())) + '\n')
    extra = sorted(pair for pair, reasons in needed.items() if 'installed' not in reasons)
    check.require({key for key in notices if key.startswith('extra-notices/')} ==
                  {'extra-notices/' + source + '_' + version + '/copyright'
                   for source, version in extra}, 'W22 refresh extra notices')
    for source, version in extra:
        path = 'extra-notices/' + source + '_' + version + '/copyright'
        notice_rows.append('\t'.join(('source', '-', '-', source, version, path,
                                      hashlib.sha256(notices[path]).hexdigest())) + '\n')
    notice_data = ''.join(notice_rows).encode()
    check.notice_index(notice_data, installed, needed, selected, links, notices)
    in_image = selected.get('usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv')
    if in_image is not None:
        check.require(in_image == notice_data and
                      notices.get('project/THIRD-PARTY-NOTICES.tsv') == notice_data,
                      'W22 refresh image and bundle notice index differ: rebuild image and bundle')

    changed = {INDEX: source_index, INSTALLED: installed_data,
               NOTICES: notices_path.read_bytes(), TSV: notice_data}
    new_pins = {rel: hashlib.sha256(changed[rel] if rel in changed else
                                   (ROOT / rel).read_bytes()).hexdigest()
                for rel in PINNED}
    changed[PIN_FILE] = (json.dumps(new_pins, indent=2, sort_keys=True) + '\n').encode()
    notices_changed = (ROOT / NOTICES).read_bytes() != changed[NOTICES]
    differing = []
    for rel, data in changed.items():
        path = ROOT / rel
        old = path.read_bytes() if path.exists() else b''
        if old == data:
            continue
        differing.append(rel)
        print(f'{rel}: {hashlib.sha256(old).hexdigest()} -> '
              f'{hashlib.sha256(data).hexdigest()}')
        if not dry_run:
            path.write_bytes(data)
    if not differing:
        print('W22 fixtures unchanged')
    if notices_changed:
        print('Review the notices digest in tools/publish-freeze.txt before committing.')
    print('W22 refresh: ' + ('dry run' if dry_run else 'written') +
          f' ({len(installed)} installed, {len(extra)} source-only)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--refresh', nargs=3, metavar=('BUNDLE', 'ROOT_TAR', 'SIGNERS'))
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    if args.dry_run and not args.refresh:
        parser.error('--dry-run requires --refresh')
    try:
        if args.refresh:
            refresh(*map(Path, args.refresh), dry_run=args.dry_run)
        else:
            installed_count, extra_count = prove()
            print(f'W22 notice index: PASS {installed_count} installed, '
                  f'{extra_count} source-only')
    except (OSError, ValueError, check.Refusal, subprocess.TimeoutExpired) as error:
        raise SystemExit(f'W22 notice index: FAIL {error}') from error
