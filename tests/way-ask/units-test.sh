#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side static check of the service units' start-up ordering.
#
#   sh tests/way-ask/units-test.sh [TREE]
#
# A unit whose sandbox names a /run directory (ReadWritePaths=, ReadOnlyPaths=,
# without the "-" that makes a path optional) fails to start with 226/NAMESPACE
# when that directory does not exist yet. Each such directory must be the
# unit's own RuntimeDirectory=, made by tmpfiles before services start, or the
# RuntimeDirectory= of a unit this one is ordered After= whose start-up type
# makes systemd wait past the directory's creation (exec, notify, forking or
# oneshot; simple, the default, counts a unit started as soon as it has forked).
# The answer units also keep their restart policy, and the image's drop-ins
# must not change their type. TREE defaults to this repository.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
exec python3 -I - "${1:-$WL}" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
failures = []
# Where the image's and the instance payloads' units and tmpfiles lines live.
TREES = ('image', 'desktop', 'services', 'tools/instance')

def files(pattern):
    for tree in TREES:
        yield from sorted((root / tree).rglob(pattern))

def units():
    for path in files('*.service'):
        yield path.relative_to(root), path

def parse(path):
    # systemd allows repeated keys; keep every value of each key.
    data = {}
    section = None
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line[0] in '#;':
            continue
        if line.startswith('['):
            section = line.strip('[]')
            continue
        key, _, value = line.partition('=')
        data.setdefault((section, key.strip()), []).append(value.strip())
    return data

def words(data, section, key):
    return [w for v in data.get((section, key), []) for w in v.split()]

tmpfiles = set()
for path in files('*'):
    if not path.is_file():
        continue
    if path.suffix not in ('.sh', '.conf', '') and path.name != 'builder.sh':
        continue
    try:
        text = path.read_text()
    except (UnicodeDecodeError, OSError):
        continue
    tmpfiles.update(re.findall(r"(?:^|['\"\\n])d (/run/[A-Za-z0-9_.-]+) ", text, re.M))

parsed = {rel: parse(path) for rel, path in units()}
owners = {}
for rel, data in parsed.items():
    for d in words(data, 'Service', 'RuntimeDirectory'):
        owners.setdefault('/run/' + d.split('/')[0], []).append(rel)

checked = 0
for rel, data in parsed.items():
    own = ['/run/' + d for d in words(data, 'Service', 'RuntimeDirectory')]
    after = set(words(data, 'Unit', 'After'))
    for key in ('ReadWritePaths', 'ReadOnlyPaths'):
        for path in words(data, 'Service', key):
            if path.startswith(('-', '+')) or not path.startswith('/run/'):
                continue
            checked += 1
            top = '/run/' + path.split('/')[2]
            if any(path == d or path.startswith(d + '/') for d in own) or top in tmpfiles:
                continue
            ok = False
            for owner in owners.get(top, []):
                kind = (parsed[owner].get(('Service', 'Type')) or ['simple'])[-1]
                if owner.name in after and kind in ('exec', 'notify', 'notify-reload', 'forking', 'oneshot'):
                    ok = True
                elif owner.name in after:
                    failures.append(f'{rel}: {key} {path} is made by {owner} (Type={kind}), '
                                    'which systemd counts started before the directory exists')
            if not ok and not owners.get(top):
                failures.append(f'{rel}: {key} {path}: no unit, tmpfiles line or own RuntimeDirectory makes it')
            elif not ok and not any(o.name in after for o in owners[top]):
                failures.append(f'{rel}: {key} {path}: not ordered After= its owner {owners[top][0]}')

for name in ('wayllm-broker.service', 'way-ask.service'):
    data = parsed.get(pathlib.Path('tools/instance/payloads/way-ask') / name)
    if data is None:
        failures.append(f'{name}: missing')
        continue
    if (data.get(('Service', 'Restart')) or [''])[-1] != 'on-failure':
        failures.append(f'{name}: no Restart=on-failure (the second line of defence)')
    if not data.get(('Unit', 'StartLimitBurst')):
        failures.append(f'{name}: restart policy without an explicit start limit')
    if name == 'wayllm-broker.service' and \
       (data.get(('Service', 'RuntimeDirectoryMode')) or [''])[-1] != '1775':
        failures.append('wayllm-broker.service: runtime directory is not sticky')
builder = root / 'image/builder.sh'
if builder.exists():
    for block in re.findall(r'image\.conf" <<\'UNIT\'\n(.*?)\nUNIT', builder.read_text(), re.S):
        if re.search(r'^Type=', block, re.M):
            failures.append('image/builder.sh: an image drop-in sets Type= on a service')

for failure in failures:
    print(f'units-test: FAIL {failure}')
if failures:
    print(f'units-test: FAILED ({len(failures)} of {checked} sandbox paths and policies)')
    sys.exit(1)
print(f'units-test: PASS ({checked} sandbox /run paths in {len(parsed)} units; answer-unit restart policy)')
PY
