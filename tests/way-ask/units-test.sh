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
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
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
# The AI setup service (docs/interfaces/way-ai-modes.md, "The setup service"). This reads the
# units' text; that systemd starts them so, and what each line does, only a guest shows.
def one(data, section, key):
    return (data.get((section, key)) or [None])[-1]
setup_socket = root / 'image/guest/way-ai-setup.socket'
setup_service = root / 'image/guest/way-ai-setup@.service'
if not setup_socket.exists() or not setup_service.exists():
    failures.append('the AI setup socket or service unit is missing')
else:
    sock = parse(setup_socket)
    serv = parse(setup_service)
    wanted = {('Socket', 'ListenSequentialPacket'): '/run/way-ai-setup.sock',
              ('Socket', 'SocketUser'): 'root', ('Socket', 'SocketGroup'): 'wayuser',
              ('Socket', 'SocketMode'): '0660', ('Socket', 'Accept'): 'yes',
              ('Socket', 'TriggerLimitIntervalSec'): '0', ('Unit', 'DefaultDependencies'): 'no',
              ('Unit', 'ConditionPathExists'): '/etc/way/setup'}
    for key, value in wanted.items():
        if one(sock, *key) != value:
            failures.append(f'way-ai-setup.socket: {key[1]} is {one(sock, *key)}, not {value}')
    for key in ('After', 'Requires'):
        if 'way-firstboot.service' not in words(sock, 'Unit', key):
            failures.append(f'way-ai-setup.socket: not {key}= way-firstboot.service (the owner account)')
    if not (one(sock, 'Socket', 'MaxConnections') or '').isdigit() or int(one(sock, 'Socket', 'MaxConnections')) < 2:
        failures.append('way-ai-setup.socket: one connection could reserve the only instance')
    wanted = {('Service', 'StandardInput'): 'socket', ('Service', 'StandardOutput'): 'journal',
              ('Service', 'StandardError'): 'journal', ('Service', 'User'): 'root',
              ('Service', 'NoNewPrivileges'): 'yes', ('Service', 'PrivateNetwork'): 'yes',
              ('Service', 'RestrictAddressFamilies'): 'AF_UNIX', ('Service', 'ProtectSystem'): 'strict',
              ('Service', 'PrivateTmp'): 'yes', ('Service', 'ProtectHome'): 'yes',
              ('Service', 'RestrictNamespaces'): 'yes', ('Service', 'DevicePolicy'): 'closed',
              ('Service', 'LimitCORE'): '0', ('Service', 'UMask'): '0022',
              ('Service', 'ExecStart'): '/usr/lib/way-w1/way-launch monitor /usr/lib/way-image/way-ai-setup serve'}
    for key, value in wanted.items():
        if one(serv, *key) != value:
            failures.append(f'way-ai-setup@.service: {key[1]} is {one(serv, *key)}, not {value}')
    caps = set(words(serv, 'Service', 'CapabilityBoundingSet'))
    if caps != {'CAP_CHOWN', 'CAP_DAC_OVERRIDE', 'CAP_FOWNER', 'CAP_AUDIT_WRITE'}:
        failures.append(f'way-ai-setup@.service: capability bounding set {sorted(caps)}')
    if serv.get(('Service', 'AmbientCapabilities')):
        failures.append('way-ai-setup@.service: ambient capabilities would reach its children')
    if set(words(serv, 'Service', 'ReadWritePaths')) != {'/etc/wayllm/providers.d', '/etc/wayllm/keys',
                                                         '/run/way-ai-setup'}:
        failures.append('way-ai-setup@.service: writable paths beyond the provider, key and lock folders')
    for key in ('RuntimeMaxSec', 'MemoryMax', 'TasksMax'):
        if not one(serv, 'Service', key):
            failures.append(f'way-ai-setup@.service: no {key} bound')
    if words(serv, 'Service', 'DeviceAllow') != ['/dev/way', 'rw']:
        failures.append('way-ai-setup@.service: devices beyond /dev/way')
# The setup helper validates a staged provider file with the broker's own launcher, the
# program the broker unit runs, in the image and in the instance payload alike: on the image
# the broker is linked against the image's libraries and runs directly; only the instance
# payload has a private loader (and image/packages/check.py forbids it on an image).
helper = root / 'image/ai_setup.rs'
if helper.exists():
    found = re.search(r'^const BROKER: &str = "([^"]+)";', helper.read_text(), re.M)
    launcher = found.group(1) if found else None
    starts = []
    broker_unit = root / 'tools/instance/payloads/way-ask/wayllm-broker.service'
    if broker_unit.exists():
        starts += [v.split()[0] for v in parse(broker_unit).get(('Service', 'ExecStart'), []) if v]
    for script in ('image/debian/root.sh', 'tools/instance/payloads/way-ask/run.sh'):
        text = (root / script).read_text() if (root / script).exists() else ''
        starts += re.findall(r'^ExecStart=(/\S+)', text, re.M)
        if not re.search(r'for name in wayllm-broker [^;]*; do\n\s+cat > "/usr/local/bin/\$name"', text):
            failures.append(f'{script}: does not install the broker launcher /usr/local/bin/wayllm-broker')
    broker_starts = [start for start in starts if start.endswith('wayllm-broker')]
    if not launcher or not broker_starts or any(start != launcher for start in broker_starts):
        failures.append(f'image/ai_setup.rs: the validator runs {launcher}, the broker unit runs {sorted(set(broker_starts))}')
# The image's root step (the Debian base's fresh root, image/debian/root.sh).
builder = root / 'image/debian/root.sh'
if not builder.exists():
    failures.append('image/debian/root.sh: missing')
else:
    text = builder.read_text()
    enables = re.findall(r'^\s*systemctl enable (.*?)(?<!\\)$', text.replace('\\\n', ' '), re.M)
    if not any('way-ai-setup.socket' in enable.split() for enable in enables):
        failures.append('image/debian/root.sh: the AI setup socket is not enabled')
    if not re.search(r"^\s*! command -v pkexec >/dev/null \|\| fail", text, re.M):
        failures.append('image/debian/root.sh: the build does not refuse an installed pkexec')
    if 'd /run/way-ai-setup 0700 root root -' not in text:
        failures.append('image/debian/root.sh: no root-only lock folder for the setup service')
    for block in re.findall(r'image\.conf" <<\'UNIT\'\n(.*?)\nUNIT', text, re.S):
        if re.search(r'^Type=', block, re.M):
            failures.append('image/debian/root.sh: an image drop-in sets Type= on a service')

for failure in failures:
    print(f'units-test: FAIL {failure}')
if failures:
    print(f'units-test: FAILED ({len(failures)} of {checked} sandbox paths and policies)')
    sys.exit(1)
print(f'units-test: PASS ({checked} sandbox /run paths in {len(parsed)} units; answer-unit restart policy)')
PY
