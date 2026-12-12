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
import lzma
import tarfile


ROOT = Path(__file__).resolve().parents[2]
CODE_ROOT = ROOT
PIN_DIR = 'tests/way-sources/pins/'
INDEX = PIN_DIR + 'SOURCES-INDEX.tsv'
INSTALLED = PIN_DIR + 'installed.tsv'
# The host fixture of the bundle's notices: its validated members in one canonical sorted tar
# (mtime 0, uid and gid 0, mode 0644, no owner names) in one exact xz framing. pins.json holds
# the digest of the canonical tar, so the signed bundle's epoch does not move it; the file
# itself must be exactly fixture_bytes() of its members, the bytes the freeze line clears.
# The freeze clears one content per path (tools/publish-freeze.txt), and the history keeps
# each earlier version: a changed fixture takes a new name here.
NOTICES = PIN_DIR + 'notices-canonical.tar.xz'
FIXTURE_LIMIT = 128 * 1024 * 1024
TSV = 'image/debian/THIRD-PARTY-NOTICES.tsv'
PREVIEW = 'image/packages/debian/preview.list'
OWN = 'image/packages/debian/own.list'
ARCHIVE = 'tools/instance/debian/archive-pins'
BOOT_PACKAGES = 'image/debian/boot-packages.txt'
PIN_FILE = PIN_DIR + 'pins.json'
BRAND_PACKAGES = {'waylinux-brand': 'brand', 'waylinux-base-files': 'base-files'}

# The reviewed notice members that no pinned input names: the image's common licences
# (base-files) and the project notices (the PROJECT_NOTICES files, LICENSES/ and the shipped
# index in usr/share/doc/waylinux/). The fixture holds exactly these, one copyright per
# installed package and one notice per source-only pair. A refresh whose validated bundle
# holds any other member refuses until this list is reviewed and changed.
COMMON_LICENCES = (
    'AGPL-3.0', 'Apache-2.0', 'Artistic', 'Artistic-2.0', 'BSD', 'BSL-1.0', 'CC-BY-3.0',
    'CC-BY-4.0', 'CC-BY-SA-3.0', 'CC-BY-SA-4.0', 'CC0-1.0', 'GFDL', 'GFDL-1.1', 'GFDL-1.2',
    'GFDL-1.3', 'GPL', 'GPL-1', 'GPL-2', 'GPL-3', 'LGPL', 'LGPL-2', 'LGPL-2.1', 'LGPL-3',
    'MPL-1.1', 'MPL-2.0', 'OFL-1.1')
PROJECT_MEMBERS = (
    'COPYING', 'LICENSES/exceptions/Linux-syscall-note', 'LICENSES/other/Apache-2.0',
    'LICENSES/other/LicenseRef-waylinux-brand-proposed', 'LICENSES/preferred/GPL-2.0',
    'LICENSES/preferred/GPL-3.0', 'NOTICE', 'THIRD-PARTY-NOTICES.tsv', 'docs/LICENSING.md',
    'docs/TRADEMARKS.md')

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


def canonical_tar(members):
    """The one serialization of a notice member set: sorted, fixed metadata, GNU long names."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.GNU_FORMAT,
                      encoding='utf-8') as archive:
        for key in sorted(members):
            info = tarfile.TarInfo(check.name(key))
            info.size = len(members[key])
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            archive.addfile(info, io.BytesIO(members[key]))
    return buffer.getvalue()


def fixture_bytes(members):
    """xz framing (below the publish check's large-file bound); the pin is on the tar inside."""
    return lzma.compress(canonical_tar(members), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64,
                         preset=9 | lzma.PRESET_EXTREME)


def fixture_members(data):
    """(canonical tar, members) of a fixture; refuses anything but the canonical form."""
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    try:
        raw = decoder.decompress(data, FIXTURE_LIMIT + 1)
    except lzma.LZMAError as error:
        raise check.Refusal('W22 notice fixture encoding') from error
    check.require(len(raw) <= FIXTURE_LIMIT and decoder.eof and not decoder.unused_data,
                  'W22 notice fixture encoding')
    members, previous = {}, ''
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:', encoding='utf-8') as archive:
            for member in archive:
                key = check.name(member.name)
                check.require(member.isfile() and not member.issparse() and
                              member.mtime == 0 and member.mode == 0o644 and
                              member.uid == 0 and member.gid == 0 and
                              member.uname == '' and member.gname == '' and
                              key > previous and len(members) < 20000 and
                              member.size <= check.MAX_COPYRIGHT, 'W22 notice fixture member')
                previous = key
                members[key] = archive.extractfile(member).read(member.size + 1)
                check.require(len(members[key]) == member.size, 'W22 notice fixture member')
    except tarfile.TarError as error:
        raise check.Refusal('W22 notice fixture format') from error
    check.require(canonical_tar(members) == raw, 'W22 notice fixture not canonical')
    # One file per member set: another valid xz framing of the same tar is not the fixture.
    check.require(fixture_bytes(members) == data, 'W22 notice fixture framing not canonical')
    return raw, members


def expected_members(installed, extra):
    """The exact member names of a fixture for these packages and source-only pairs."""
    return ({'copyright/' + pkg for pkg in installed} |
            {'common-licenses/' + key for key in COMMON_LICENCES} |
            {'extra-notices/' + source + '_' + version + '/copyright'
             for source, version in extra} |
            {'project/' + rel for rel in PROJECT_MEMBERS})


def reviewed_member_set(members, installed, extra, reason):
    check.require(set(members) == expected_members(installed, extra) and
                  all(members.values()), reason)


def brand_values():
    # The tracked current notice index uses the project's default build inputs.
    with mock.patch.dict(os.environ, {'WL_HOME_URL': ''}):
        return brand.conf(ROOT / 'brand/brand.conf', base='debian')


def brand_notices(installed, notices, values=None):
    values = values or brand_values()
    for pkg, kind in BRAND_PACKAGES.items():
        key = 'copyright/' + pkg
        expected = brand.copyright_text(values, kind, 'debian').encode()
        check.require(installed.get(pkg, {}).get('Version') == values['IMAGE_VERSION'] and
                      notices.get(key) == expected,
                      'W22 brand copyright changed: rebuild bundle and run --refresh')


def current_notice_index(archived):
    """Keep every reviewed W22 row, updating only the two packages built by this tree."""
    values = brand_values()
    result = []
    for line in archived.splitlines(keepends=True):
        columns = line.decode().rstrip('\n').split('\t')
        if columns[0] == 'installed' and columns[1] in BRAND_PACKAGES:
            name = columns[1]
            notice = brand.copyright_text(values, BRAND_PACKAGES[name], 'debian').encode()
            columns[2] = columns[4] = values['IMAGE_VERSION']
            columns[6] = hashlib.sha256(notice).hexdigest()
            line = ('\t'.join(columns) + '\n').encode()
        result.append(line)
    return b''.join(result)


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
    canonical, notices = fixture_members(inputs[NOTICES])
    for rel, digest in pins().items():
        data = canonical if rel == NOTICES else inputs[rel]
        check.require(hashlib.sha256(data).hexdigest() == digest,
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

    check.require(all(key.startswith(('copyright/', 'extra-notices/', 'common-licenses/',
                                      'project/')) for key in notices) and
                  {key for key in notices if key.startswith('copyright/')} ==
                  {'copyright/' + pkg for pkg in installed}, 'W22 pinned notice member set')
    selected = {}
    for pkg in installed:
        selected['usr/share/doc/' + pkg + '/copyright'] = notices['copyright/' + pkg]
    extra = {pair for pair, reasons in needed.items() if 'installed' not in reasons}
    expected_extra = {'extra-notices/' + name + '_' + version + '/copyright'
                      for name, version in extra}
    check.require({key for key in notices if key.startswith('extra-notices/')} == expected_extra,
                  'W22 pinned extra notices differ from source index')
    # Every member name is accounted for by a checked input or the reviewed lists above, and
    # every member holds text; this does not rest on what notice_index admits.
    reviewed_member_set(notices, installed, extra, 'W22 pinned notice member set')
    # Check the archived image against its own pinned package versions and actual notice bytes.
    archived = notices['project/THIRD-PARTY-NOTICES.tsv']
    check.notice_index(archived, installed, needed, selected, {}, notices)
    check.require(read(TSV) == current_notice_index(archived),
                  'current image notice index differs from the archived rows and current brand inputs')
    return len(installed), len(extra)


PROJECT_NOTICES = ('COPYING', 'NOTICE', 'docs/LICENSING.md', 'docs/TRADEMARKS.md')


def project_notices(path, epoch):
    """The signed project archive's notice files and tracked index, with its R5 metadata rules."""
    check.regular(path, 128 * 1024 * 1024)
    found, previous, count, total = {}, '', 0, 0
    with check.tar_reader(path) as archive:
        for member in archive:
            count += 1
            check.require(count <= 20000 and member.isfile() and not member.issparse() and
                          0 <= member.size <= 8 * 1024 * 1024, 'W22 refresh project member')
            rel = check.name(member.name)
            check.require(rel.startswith('project/') and '.git' not in rel.split('/') and
                          rel > previous and member.uid == 0 and member.gid == 0 and
                          member.mtime == epoch, 'W22 refresh project archive')
            previous = rel
            total += member.size
            check.require(total <= 128 * 1024 * 1024, 'W22 refresh project size')
            data = archive.extractfile(member).read(member.size + 1)
            check.require(len(data) == member.size, 'W22 refresh project member size')
            path_in = rel.removeprefix('project/')
            if (path_in in PROJECT_NOTICES or path_in.startswith('LICENSES/') or
                    path_in == TSV):
                found[rel] = data
    return found


def bundle_notices(bundle, fields, epoch, installed, needed, selected, links):
    """Every signed notice member, checked like the verifier's R4 set (no other member)."""
    path = bundle / fields['notices']
    proofs = check.members(path, epoch, 128 * 1024 * 1024)  # R7: names, order, owner, mtime
    notices = check.notice_bytes(path)
    check.require(set(proofs) == set(notices) and
                  all(proofs[key][:2] == (len(data), hashlib.sha256(data).hexdigest())
                      for key, data in notices.items()), 'W22 refresh notices read')
    project = project_notices(bundle / fields['project'], epoch)
    expected = {}
    for pkg in installed:
        expected['copyright/' + pkg] = check.copyright_for(pkg, selected, links)
    for key, data in check.common_licences(selected, links).items():
        expected['common-licenses/' + key] = data
    for rel, data in project.items():
        if rel != 'project/' + TSV:
            expected[rel] = data
    for rel, data in selected.items():
        if rel.startswith('usr/share/doc/waylinux/'):
            expected['project/' + rel.removeprefix('usr/share/doc/waylinux/')] = data
    extra = {'extra-notices/' + source + '_' + version + '/copyright'
             for (source, version), reasons in needed.items() if 'installed' not in reasons}
    check.require(set(notices) == set(expected) | extra and not set(expected) & extra,
                  'W22 refresh notice member set')
    for key, data in expected.items():
        check.require(notices[key] == data, 'W22 refresh notice member differs: ' + key)
    check.require(all(notices[key] for key in extra), 'W22 refresh extra notice empty')
    return notices, project


def previous_index(in_image, bundled, tracked, computed):
    """Admit an image and bundle that still ship the tracked index, for one closure change.

    The strict refresh needs the image's and the bundle's notice index to equal the newly
    computed one. When only the source closure changed (a companion or other source-only
    pair), that image was necessarily built from the tracked index, which lacks the new row,
    and no builder can stage a row the tracked file does not hold. This admits that one
    shape and nothing wider: both copies byte-equal to the tracked index, identical
    installed rows, and a real change in the source-only rows. The emitted fixtures then
    need a new image and bundle built from them before any full-disk source proof.
    """
    check.require(in_image is not None and bundled is not None,
                  'W22 bootstrap previous index absent from image or bundle')
    check.require(in_image == tracked and bundled == tracked,
                  'W22 bootstrap previous index differs from the tracked index')
    check.require(computed != tracked,
                  'W22 bootstrap not needed: use the strict refresh')
    try:
        old_lines = tracked.decode('utf-8').splitlines()
        new_lines = computed.decode('utf-8').splitlines()
    except UnicodeError as error:
        raise check.Refusal('W22 bootstrap previous index encoding') from error
    check.require(old_lines and new_lines and old_lines[0] == new_lines[0] and
                  len(set(old_lines)) == len(old_lines) and
                  all(line.split('\t', 1)[0] in ('installed', 'source') for line in old_lines[1:]),
                  'W22 bootstrap previous index format')

    def kind(lines, name):
        return [line for line in lines[1:] if line.startswith(name + '\t')]

    check.require(kind(old_lines, 'installed') == kind(new_lines, 'installed'),
                  'W22 bootstrap installed rows changed: rebuild image and bundle')
    old_source, new_source = set(kind(old_lines, 'source')), set(kind(new_lines, 'source'))
    added, removed = sorted(new_source - old_source), sorted(old_source - new_source)
    check.require(added or removed, 'W22 bootstrap not needed: use the strict refresh')
    for line in removed:
        print('W22 bootstrap: source row removed: ' + '\t'.join(line.split('\t')[3:5]))
    for line in added:
        print('W22 bootstrap: source row added: ' + '\t'.join(line.split('\t')[3:5]))
    return added, removed


def refresh(bundle, root_tar, signers, dry_run=False, bootstrap=False):
    """Derive the host fixtures from a complete offline bundle and its image root.

    bootstrap admits an image and bundle that still ship the tracked notice index
    (see previous_index); the default stays strict.
    """
    # The manifest bytes parsed below must be the ones whose signature was checked.
    manifest_sha = hashlib.sha256(check.small(bundle / 'SOURCES-MANIFEST', 1024 * 1024)).hexdigest()
    signed_bundle(bundle, signers)
    archive_pins = check.pins(ROOT / ARCHIVE)
    fields, _assets = check.manifest(bundle, expected_pins=archive_pins,
                                     expected_sha256=manifest_sha)
    epoch = int(fields['epoch'])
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

    notices, project = bundle_notices(bundle, fields, epoch, installed, needed, selected, links)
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
    for source, version in extra:
        path = 'extra-notices/' + source + '_' + version + '/copyright'
        notice_rows.append('\t'.join(('source', '-', '-', source, version, path,
                                      hashlib.sha256(notices[path]).hexdigest())) + '\n')
    notice_data = ''.join(notice_rows).encode()
    check.notice_index(notice_data, installed, needed, selected, links, notices)
    in_image = selected.get('usr/share/doc/waylinux/THIRD-PARTY-NOTICES.tsv')
    bundled = notices.get('project/THIRD-PARTY-NOTICES.tsv')
    in_project = project.get('project/image/debian/THIRD-PARTY-NOTICES.tsv')
    tracked = (ROOT / TSV).read_bytes()
    members = dict(notices)
    if bootstrap:
        previous_index(in_image, bundled, tracked, notice_data)
        check.require(in_project == tracked,
                      'W22 bootstrap previous index differs from the tracked index')
        # The one member that copies the image's index becomes the index the next image
        # ships; every other member is the signed bundle's own bytes.
        members['project/THIRD-PARTY-NOTICES.tsv'] = notice_data
    else:
        check.require(in_image is not None and in_image == notice_data and
                      bundled == notice_data and in_project == notice_data,
                      'W22 refresh image and bundle notice index differ: rebuild image and bundle')

    reviewed_member_set(members, installed, extra,
                        'W22 refresh notice members are not the reviewed list: '
                        'review COMMON_LICENCES and PROJECT_MEMBERS')
    canonical = canonical_tar(members)
    fixture = fixture_bytes(members)
    changed = {INDEX: source_index, INSTALLED: installed_data, NOTICES: fixture, TSV: notice_data}
    new_pins = {rel: hashlib.sha256(canonical if rel == NOTICES else changed[rel]
                                   if rel in changed else (ROOT / rel).read_bytes()).hexdigest()
                for rel in PINNED}
    changed[PIN_FILE] = (json.dumps(new_pins, indent=2, sort_keys=True) + '\n').encode()
    notices_changed = (not (ROOT / NOTICES).exists() or
                       (ROOT / NOTICES).read_bytes() != changed[NOTICES])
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
    print(f'{NOTICES} canonical tar: {hashlib.sha256(canonical).hexdigest()} '
          f'({len(members)} members; signed bundle epoch {epoch})')
    if notices_changed:
        print('Review the fixture digest in tools/publish-freeze.txt before committing: '
              'a changed fixture needs a new NOTICES name and its own cleared line.')
    if bootstrap:
        print('W22 bootstrap: the image and bundle still ship the previous index; build a new '
              'image and bundle from these fixtures before any full-disk source proof.')
    print('W22 refresh: ' + ('dry run' if dry_run else 'written') +
          (' from the previous index' if bootstrap else '') +
          f' ({len(installed)} installed, {len(extra)} source-only)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--refresh', nargs=3, metavar=('BUNDLE', 'ROOT_TAR', 'SIGNERS'))
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--bootstrap-previous-index', action='store_true',
                        help='admit an image and bundle that still ship the tracked notice '
                             'index after a source-only closure change')
    args = parser.parse_args()
    if args.dry_run and not args.refresh:
        parser.error('--dry-run requires --refresh')
    if args.bootstrap_previous_index and not args.refresh:
        parser.error('--bootstrap-previous-index requires --refresh')
    try:
        if args.refresh:
            refresh(*map(Path, args.refresh), dry_run=args.dry_run,
                    bootstrap=args.bootstrap_previous_index)
        else:
            installed_count, extra_count = prove()
            print(f'W22 notice index: PASS {installed_count} installed, '
                  f'{extra_count} source-only')
    except (OSError, ValueError, check.Refusal, subprocess.TimeoutExpired) as error:
        raise SystemExit(f'W22 notice index: FAIL {error}') from error
