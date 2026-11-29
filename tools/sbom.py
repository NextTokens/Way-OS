#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate or verify an offline SPDX 2.3 JSON inventory of a Debian preview image.

Input may be an extracted metadata directory (paths below its root match the image),
or a standalone qcow2 read with the repository's existing image reader. The optional
SOURCES-INDEX.tsv is produced by bundle-sources.py and supplies exact source paths.
"""
import argparse
import configparser
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
sys.path.append(str(Path(__file__).resolve().parent))
import toolroot_path  # noqa: E402,F401  select the tool root before running qemu-img

ROOT = Path(__file__).resolve().parents[1]
ATOM = re.compile(r'[A-Za-z0-9][A-Za-z0-9+._:~-]*\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
PROGRAM = re.compile(r'([0-9a-f]{64})  (/[A-Za-z0-9._+/-]+)\Z')
MANIFEST_FILE = re.compile(r'([0-9a-f]{64})  ([A-Za-z0-9._+/-]+)\Z')
SOURCE = re.compile(r'([A-Za-z0-9+._-]+)(?: \(([^() ]+)\))?\Z')
LIMIT = 16 * 1024 * 1024
SOURCE_DIR = {'w1': 'services/', 'auditlog': 'services/auditlog/',
              'ask': 'services/', 'agentic': 'services/agentic/',
              'desktop': 'desktop/', 'prompt': 'desktop/prompt/', 'image': 'image/'}


class Refusal(ValueError):
    """An input or SBOM failed the inventory contract."""


def need(ok, message):
    if not ok:
        raise Refusal(message)


def read(path, limit=LIMIT):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit,
         f'missing or oversized input: {path.name}')
    data = path.read_bytes()
    need(len(data) <= limit, f'oversized input: {path.name}')
    return data


def stanzas(data):
    result = []
    for block in data.decode('utf-8').split('\n\n'):
        if not block.strip():
            continue
        item = {}
        for line in block.splitlines():
            if line.startswith((' ', '\t')):
                need(bool(item), 'orphan status continuation')
                item[next(reversed(item))] += '\n' + line[1:]
                continue
            key, sep, value = line.partition(':')
            need(bool(sep) and (not value or value.startswith(' ')) and key not in item,
                 'malformed status stanza')
            item[key] = value.lstrip(' ')
        result.append(item)
    return result


def manifest(data):
    fields = {}
    for line in data.decode('utf-8').splitlines():
        if '=' not in line:
            continue
        key, value = line.split('=', 1)
        need(key not in fields, 'duplicate image manifest field')
        fields[key] = value
    need(fields.get('dist') == 'debian' and fields.get('format') == '1',
         'not a Debian image manifest')
    need(re.fullmatch(r'20[0-9]{6}T[0-9]{6}Z', fields.get('archive_snapshot', '')),
         'image snapshot missing')
    return fields


def staged_programs(data):
    result = {}
    for line in data.decode('utf-8').splitlines():
        match = MANIFEST_FILE.fullmatch(line)
        if not match:
            continue
        path = match[2]
        if not (path.startswith('bin/') and '/' not in path[4:] or
                path == 'prompt/pam_way_rights.so'):
            continue
        need(path not in result and all(part not in ('', '.', '..') for part in path.split('/')),
             'invalid or duplicate image program manifest row')
        result[path] = match[1]
    return result


def pinned_indexes(data):
    rows = [line.split() for line in data.decode('ascii').splitlines()
            if line and not line.startswith('#')]
    snapshots = [row[1] for row in rows if row[0] == 'snapshot' and len(row) == 2]
    entries = [row for row in rows if row[0] == 'index']
    need(len(snapshots) == 1 and len(entries) == 3,
         'pinned archive metadata incomplete')
    env = read(ROOT / 'tools/instance/debian/image.env', 8192).decode('utf-8')
    addresses = {}
    for key in ('WL_ARCHIVE_URL', 'WL_ARCHIVE_SECURITY_URL'):
        match = re.search(r'^' + key + r'="([^"]+)"$', env, re.M)
        need(match is not None, 'archive address missing')
        address = match[1].rstrip('/')
        addresses[address.rsplit('/', 1)[-1]] = address.removeprefix('https://')
    found = {}
    for row in entries:
        need(len(row) == 4 and SHA.fullmatch(row[3]), 'pinned index row')
        archive, sep, suite = row[1].partition('/')
        need(sep and archive in addresses and suite, 'pinned index address')
        name = f'{addresses[archive]}/{snapshots[0]}/dists/{suite}/InRelease'.replace('/', '_')
        need(name not in found, 'duplicate pinned index')
        found[name] = row[3]
    return snapshots[0], found


def sealed_indexes(data, snapshot, count, expected):
    recorded, fields, own = {}, {}, {}
    for line in data.decode('utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (\S+)', line)
        if match:
            need(match[2] not in recorded, 'duplicate sealed index')
            recorded[match[2]] = match[1]
        elif '=' in line:
            key, value = line.split('=', 1)
            if key == 'own':
                name, sep, version = value.partition('=')
                need(sep and ATOM.fullmatch(name) and ATOM.fullmatch(version)
                     and name not in own, 'own package record')
                own[name] = version
                continue
            need(key not in fields, 'duplicate archive record field')
            fields[key] = value
        else:
            raise Refusal('malformed archive record')
    need(fields.get('snapshot') == snapshot and fields.get('packages') == str(count)
         and recorded == expected, 'image sealed indexes differ from pins')
    return own


def source_pair(item):
    match = SOURCE.fullmatch(item.get('Source', item['Package']))
    need(match is not None, 'malformed source field')
    return match[1], match[2] or re.sub(r'\+b[0-9]+$', '', item['Version'])


def source_index(data):
    lines = data.decode('utf-8').splitlines()
    need(lines and lines[0] == 'kind\tbinary_pkg\tbinary_ver\tsource_pkg\tsource_ver\tshard\tpath\tbytes\tsha256',
         'source index header')
    result = {}
    for line in lines[1:]:
        row = line.split('\t')
        need(len(row) == 9 and SHA.fullmatch(row[8]) is not None, 'source index row')
        if row[0] == 'installed':
            key = (row[1], row[2])
            result.setdefault(key, set()).add((row[3], row[4], row[5], row[6]))
    return result


def policy_paths(data):
    policy = configparser.ConfigParser(interpolation=None, strict=True)
    policy.read_string(data.decode('utf-8'))
    standard, agentic, recipes = set(), set(), {}
    for section in policy.sections():
        path = policy.get(section, 'path')
        recipe = policy.get(section, 'recipe')
        need(re.fullmatch(r'/[A-Za-z0-9._+/-]+', path) is not None and
             '..' not in path.split('/') and recipe in SOURCE_DIR, 'program policy row')
        target = agentic if recipe == 'agentic' else standard
        need(path not in standard and path not in agentic, 'duplicate program policy path')
        target.add(path)
        recipes[path] = recipe
    need(standard, 'program policy empty')
    return standard, agentic, recipes


def image_inputs(image):
    """Read the same root partition as image/packages/check.py, without mounting or booting."""
    spec = importlib.util.spec_from_file_location('way_package_check', ROOT / 'image/packages/check.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    reader = module.load_reader()
    scratch = reader.scratch_dir()
    info = json.loads(__import__('subprocess').check_output(
        ['qemu-img', 'info', '--output=json', str(image)]))
    need(info.get('format') == 'qcow2' and not info.get('backing-filename'),
         'image must be standalone qcow2')
    partitions, _ = module.gpt(reader, image, scratch, info['virtual-size'])
    roots = [(start, length) for kind, _, _, start, length in partitions
             if kind == module.reproducible.ROOT_TYPE]
    need(len(roots) == 1, 'one image root partition required')
    with tempfile.TemporaryDirectory(prefix='way-sbom-', dir=scratch) as folder:
        partition = Path(folder) / 'root'
        reader.ext4_partition(image, scratch, *roots[0], partition, [0])
        tree = module.Tree(partition)
        for name in INPUTS:
            need(name in tree.files and tree.files[name].size <= LIMIT,
                 f'image metadata absent or oversized: {name}')
        return {name: tree.read(name, LIMIT) for name in INPUTS}


INPUTS = ('var/lib/dpkg/status', 'etc/way/distribution-packages',
          'etc/way/image-manifest', 'etc/way/archive-snapshot', 'etc/way/guest-built')


def inputs(args):
    if args.image:
        return image_inputs(args.image)
    return {name: read(args.metadata_dir / name) for name in INPUTS}


def components(args):
    data = inputs(args)
    image_manifest = manifest(data['etc/way/image-manifest'])
    snapshot, expected_indexes = pinned_indexes(read(args.pins, 8192))
    need(image_manifest['archive_snapshot'] == snapshot, 'image snapshot differs from pins')
    recorded = {}
    for line in data['etc/way/distribution-packages'].decode('utf-8').splitlines():
        parts = line.split('\t')
        need(len(parts) == 2 and all(ATOM.fullmatch(x) for x in parts)
             and parts[0] not in recorded, 'distribution package row')
        recorded[parts[0]] = parts[1]
    installed = {}
    for item in stanzas(data['var/lib/dpkg/status']):
        if item.get('Status') != 'install ok installed':
            continue
        name, version = item.get('Package', ''), item.get('Version', '')
        need(ATOM.fullmatch(name) and ATOM.fullmatch(version) and
             name not in installed and item.get('Architecture'), 'installed package stanza')
        installed[name] = item
    need(recorded == {name: item['Version'] for name, item in installed.items()},
         'distribution package list differs from installed database')
    own_versions = sealed_indexes(data['etc/way/archive-snapshot'], snapshot,
                                  len(installed), expected_indexes)
    need(all(name in installed and installed[name]['Version'] == version
             for name, version in own_versions.items()), 'own package record differs from image')
    own = set(own_versions)
    indexed = source_index(read(args.source_index)) if args.source_index else {}
    programs = {}
    for line in data['etc/way/guest-built'].decode('utf-8').splitlines():
        if not line or line.startswith('#'):
            continue
        match = PROGRAM.fullmatch(line)
        need(match is not None and '..' not in match[2].split('/') and
             match[2] not in programs, 'guest-built program row')
        programs[match[2]] = match[1]
    need(programs, 'guest-built programs absent')
    standard, agentic, recipes = policy_paths(read(args.programs_policy, 1024 * 1024))
    if args.strict_policy:
        need(set(programs) in (standard, standard | agentic),
             'guest-built programs differ from image policy')
    guest_names = {path.rsplit('/', 1)[-1] for path in programs}
    for path, digest in staged_programs(data['etc/way/image-manifest']).items():
        if path.rsplit('/', 1)[-1] not in guest_names:
            programs[path] = digest
    recipe_by_name = {path.rsplit('/', 1)[-1]: recipe for path, recipe in recipes.items()}
    packages = []
    for name, item in sorted(installed.items()):
        source, source_version = source_pair(item)
        refs = indexed.get((name, item['Version']), set())
        if args.source_index and name not in own:
            need(refs and {(row[0], row[1]) for row in refs} == {(source, source_version)},
                 f'package lacks matching pinned source row: {name}')
        notice = f'usr/share/doc/{name}/copyright'
        license_id = 'GPL-3.0-or-later' if name == 'waylinux-base-files' else 'NOASSERTION'
        source_info = (f'Debian source {source} {source_version}; snapshot {snapshot}; '
                       f'notice {notice}')
        if name in own:
            source_info = f'Project source brand/; docs/LICENSING.md; notice {notice}'
        elif refs:
            source_info += '; source index ' + ', '.join(
                f'{shard}:{path}' for _, _, shard, path in sorted(refs))
        else:
            source_info += '; exact source archive reference not supplied'
        packages.append(dict(SPDXID=f'SPDXRef-Debian-{len(packages)+1}', name=name,
                             versionInfo=item['Version'], filesAnalyzed=False,
                             downloadLocation='NOASSERTION', licenseConcluded='NOASSERTION',
                             licenseDeclared=license_id, copyrightText='NOASSERTION',
                             sourceInfo=source_info))
        if name == 'waylinux-brand':
            packages[-1]['licenseComments'] = ('Licence not settled; see docs/LICENSING.md and '
                                               'LICENSES/other/LicenseRef-waylinux-brand-proposed')
    for path, digest in sorted(programs.items()):
        if path.startswith('bin/'):
            name = path.rsplit('/', 1)[-1]
            source_dir = ('services/tools/' if name == 'way-agent-run' else
                          'image/' if name == 'way-ai-setup-client' else
                          SOURCE_DIR.get(recipe_by_name.get(name), ''))
        elif path == 'prompt/pam_way_rights.so':
            source_dir = 'desktop/prompt/'
        else:
            source_dir = SOURCE_DIR.get(recipes.get(path), '')
        packages.append(dict(SPDXID=f'SPDXRef-Program-{len(packages)+1}',
                             name=path.rsplit('/', 1)[-1], versionInfo=image_manifest.get('outer_commit', 'NOASSERTION'),
                             filesAnalyzed=False, downloadLocation='NOASSERTION',
                             licenseConcluded='NOASSERTION', licenseDeclared='GPL-3.0-or-later',
                             copyrightText='NOASSERTION',
                             checksums=[dict(algorithm='SHA256', checksumValue=digest)],
                             sourceInfo=f'Project source sources-project.tar.zst:project/{source_dir}; '
                                        f'notice NOTICE; docs/LICENSING.md; image program {path}'))
    return packages, data


def document(args):
    packages, data = components(args)
    epoch = args.epoch
    need(epoch is not None and epoch >= 0, 'SOURCE_DATE_EPOCH required')
    created = datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    digest = hashlib.sha256(json.dumps([packages, created], sort_keys=True).encode()).hexdigest()
    return dict(spdxVersion='SPDX-2.3', dataLicense='CC0-1.0', SPDXID='SPDXRef-DOCUMENT',
                name='Way-OS Debian preview image',
                documentNamespace=f'https://spdx.org/spdxdocs/way-os-preview-{digest}',
                creationInfo=dict(created=created, creators=['Tool: way-sbom']),
                packages=packages,
                relationships=[dict(spdxElementId='SPDXRef-DOCUMENT',
                                    relationshipType='DESCRIBES', relatedSpdxElement=p['SPDXID'])
                               for p in packages])


def encoded(args):
    return (json.dumps(document(args), sort_keys=True, ensure_ascii=False,
                       separators=(',', ':')) + '\n').encode('utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('generate', 'verify'))
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--metadata-dir', type=Path)
    source.add_argument('--image', type=Path)
    parser.add_argument('--source-index', type=Path)
    parser.add_argument('--pins', type=Path, default=ROOT / 'tools/instance/debian/archive-pins')
    parser.add_argument('--programs-policy', type=Path, default=ROOT / 'image/programs.policy')
    parser.add_argument('--strict-policy', action='store_true',
                        help='require guest-built paths to match the supplied program policy')
    parser.add_argument('--epoch', type=int, default=os.environ.get('SOURCE_DATE_EPOCH'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = encoded(args)
        if args.command == 'generate':
            args.output.write_bytes(result)
        else:
            need(read(args.output, 64 * 1024 * 1024) == result,
                 'SBOM differs from complete image inventory')
    except (Refusal, OSError, UnicodeError, OverflowError, configparser.Error) as error:
        print(f'way-sbom: refused: {error}', file=sys.stderr)
        return 1
    print(f'way-sbom: {args.command} passed')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
