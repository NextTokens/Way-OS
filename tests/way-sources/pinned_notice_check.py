#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the shipped notice index against the pinned W22 bundle, without a VM."""
import csv
import hashlib
import importlib.util
import io
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PIN_DIR = 'tests/way-sources/pins/'
INDEX = PIN_DIR + 'SOURCES-INDEX.tsv'
INSTALLED = PIN_DIR + 'installed.tsv'
NOTICES = PIN_DIR + 'notices.tar.zst'
TSV = 'image/debian/THIRD-PARTY-NOTICES.tsv'
PREVIEW = 'image/packages/debian/preview.list'
OWN = 'image/packages/debian/own.list'
ARCHIVE = 'tools/instance/debian/archive-pins'
BOOT_PACKAGES = 'image/debian/boot-packages.txt'

# Exact signed bundle members and the image inputs from which that bundle was built.
# A package or archive change requires a new offline bundle and a reviewed fixture update.
PINS = {
    INDEX: '712b526beaa24e87a7f425413b3739cf28aeb448a0e54755f31e3f94a63b8a4e',
    INSTALLED: 'b9a762923b09786db809208bf1904fc52cdaa984f3b788e83450fdb3a88b6f91',
    NOTICES: 'f5412412e0bb95b0709f84a88be3246a3d241159a35e828d68e669529ba0fb26',
    PREVIEW: 'e3f7bd6160884f04ff0846451566affc7f82030077566925dc7a6cde1826c371',
    OWN: 'a9a031c33a88176523e8c523dcbd8e8a60ae55c6c08232467c60fc512b5f0e0c',
    ARCHIVE: '01d5a5252489bf0ecd8dc1264f526f687dd55ee497290e7569dc4c32b1a05076',
    BOOT_PACKAGES: '0ca5fdaf481ab3e998fae4e7e73c45e435be0c765f69b574e83f5a594bfc3a06',
}

spec = importlib.util.spec_from_file_location('w22_check_sources', ROOT / 'tools/check-sources.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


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

    inputs = {rel: read(rel) for rel in PINS}
    for rel, digest in PINS.items():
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


if __name__ == '__main__':
    try:
        installed_count, extra_count = prove()
    except (OSError, ValueError, check.Refusal) as error:
        raise SystemExit(f'W22 notice index: FAIL {error}') from error
    print(f'W22 notice index: PASS {installed_count} installed, {extra_count} source-only')
