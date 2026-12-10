#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host ext4 disk controls for the finished image's test-content refusal."""
import importlib.util
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  select the tool root before calling qemu-img
sys.path.insert(0, str(ROOT / 'image'))

spec = importlib.util.spec_from_file_location('package_check', ROOT / 'image/packages/check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
shipguard = check.shipguard


def disk(work, files, root_owned=True):
    """A small ext4 disk populated only with the fixture's root files. mke2fs -d gives each file
    the owner of its source (this test's own account); as on a built image, every regular file is
    then set to root's (0:0), unless root_owned is False or the file is ('owner', uid, gid, mode,
    data), whose owner it is set to. Likewise the folders on the way to the question and action clients
    (action_route.FOLDERS, the root among them) that are real folders are set to 0755 and 0:0.
    An explicit ('folder', uid, gid, mode) sets those ext4 inode fields at any path."""
    source = work / 'source'
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir()
    for name, data in files.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, tuple) and data[0] == 'folder':
            path.mkdir(parents=True, exist_ok=True)
        elif isinstance(data, tuple) and data[0] in ('mode', 'owner'):
            path.write_bytes(data[-1])
            path.chmod(data[-2])
        elif isinstance(data, tuple):
            assert data[0] == 'symlink'
            path.symlink_to(data[1])
        else:
            path.write_bytes(data)
    # Model the builder's fixed public extension modes independently of this test
    # runner's private umask; explicit mode fixtures below remain untouched.
    extension_root = 'usr/share/gnome-shell/extensions/way-desktop@waylinux'
    for name, data in files.items():
        if name.startswith(extension_root + '/') and not isinstance(data, tuple):
            (source / name).chmod(0o644)
    for folder in (extension_root, extension_root + '/schemas'):
        planted = files.get(folder)
        if (source / folder).is_dir() and not (isinstance(planted, tuple) and planted[0] == 'folder'):
            (source / folder).chmod(0o755)
    output = work / 'fixture.ext4'
    output.unlink(missing_ok=True)
    payload = sum(len(data if not isinstance(data, tuple) else data[-1]) for data in files.values()
                  if not isinstance(data, tuple) or data[0] != 'folder')
    size = f'{max(8, 2 * payload // (1024 * 1024) + 8)}M'
    made = subprocess.run(['mke2fs', '-q', '-F', '-t', 'ext4', '-d', str(source), str(output), size],
                          capture_output=True, text=True)
    assert made.returncode == 0, made.stderr
    commands = []
    for name, data in files.items():
        if isinstance(data, tuple) and data[0] == 'owner':
            owner = data[1:3]
        elif root_owned and (not isinstance(data, tuple) or data[0] == 'mode'):
            owner = (0, 0)
        else:
            continue
        commands += [f'sif /{name} uid {owner[0]}', f'sif /{name} gid {owner[1]}']
    # Explicit folder fixtures must describe the ext4 inode even when they are
    # outside the action route. mke2fs -d otherwise copies the source folder's
    # umask-dependent mode and owner, masking a deliberately locked schema.
    folders = set(shipguard.action_route.FOLDERS)
    folders.update(name for name, data in files.items()
                   if isinstance(data, tuple) and data[0] == 'folder')
    for folder in sorted(folders):
        planted = files.get(folder)
        if isinstance(planted, tuple) and planted[0] == 'folder':
            uid, gid, mode = planted[1:]
        elif root_owned and (source / folder).is_dir() and \
                (source / folder).resolve() == source.resolve() / folder:  # a real folder, no link on its way
            uid, gid, mode = 0, 0, 0o755
        else:
            continue
        commands += [f'sif /{folder} uid {uid}', f'sif /{folder} gid {gid}', f'sif /{folder} mode 0{0o40000 | mode:o}']
    if commands:
        script = work / 'owners.debugfs'
        script.write_text(''.join(command + '\n' for command in commands))
        # The tool root's debugfs (tools/toolroot-bin first in PATH, as check.py sets it).
        done = subprocess.run(['debugfs', '-w', '-f', str(script), str(output)], capture_output=True, text=True)
        assert done.returncode == 0 and 'sif:' not in done.stderr and 'not found' not in done.stderr, done.stderr
    return check.Tree(output)


HEAD = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                      check=True).stdout.strip()


def judged(tree, work, agentic=False):
    """The image check's shipment rule on one disk, by the builder's word for its kind (standard
    unless said; the agentic client's bytes from this checkout's commit, as rule A1 reads them)."""
    judge = check.Judge.__new__(check.Judge)
    judge.failures = []
    judge.work = work
    judge.agentic, judge.outer = agentic, HEAD
    try:
        judge.shipment([tree])
        return judge.failures
    finally:
        tree.system.close()


def expect_clear(findings, label):
    if findings:
        for finding in findings:
            print(finding, file=sys.stderr, flush=True)
        raise AssertionError(f'{label}: {findings}')


def built_preview(work):
    image = os.environ.get('WL_SHIPGUARD_PREVIEW')
    if not image:
        return
    image = Path(image)
    reader = check.load_reader()
    scratch = reader.scratch_dir()
    info = __import__('json').loads(subprocess.check_output(
        ['qemu-img', 'info', '--output=json', str(image)]))
    assert info['format'] == 'qcow2' and not info.get('backing-filename')
    parts, _ = check.gpt(reader, image, scratch, info['virtual-size'])
    roots = [part for part in parts if part[0] == check.reproducible.ROOT_TYPE]
    boots = [part for part in parts if part[0] == check.reproducible.BOOT_TYPE]
    assert len(roots) == 1 and len(boots) <= 1
    trees = []
    try:
        for label, part in [('root', roots[0])] + ([('boot', boots[0])] if boots else []):
            output = work / f'{label}.ext4'
            reader.ext4_partition(image, scratch, part[3], part[4], output, [0])
            trees.append(check.Tree(output, '' if label == 'root' else 'boot/'))
        judge = check.Judge.__new__(check.Judge)
        judge.failures = []
        judge.work = work
        judge.agentic, judge.outer = False, HEAD  # the standard preview
        judge.shipment(trees)
        if os.environ.get('WL_SHIPGUARD_PREVIEW_BEFORE_REMOVAL') == '1':
            # A preview built before the desktop dialog left the tree: the dialog it still
            # carries must be refused, and nothing else may be (no finding in Debian's files).
            ours = 'usr/share/gnome-shell/extensions/way-desktop@waylinux/'
            unit = 'etc/systemd/system/way-image-session.service'
            expected = {
                'shipment: old desktop approval dialog is installed: usr/lib/way-w1/way-desktop-presenter',
                'shipment: old desktop approval interface in a program: usr/lib/way-w1/way-desktop-presenter',
                f'shipment: old desktop approval runtime directory is claimed in {unit}',
                'shipment: old desktop approval runtime directory is claimed in '
                'etc/systemd/system/graphical.target.wants/way-image-session.service',
                'shipment: old desktop approval dialog is named in etc/way/image-manifest',
                f'shipment: old desktop approval socket is claimed in {ours}extension.js',
                f'shipment: old desktop approval modal dialog is claimed in {ours}extension.js',
                f'shipment: test credential, mock marker, or private key in {ours}extension.js: AI MOCK',
            } | {f'shipment: our extension file differs from its tracked bytes: {ours}{name}'
                 for name in ('extension.js', 'metadata.json', 'stylesheet.css')}
            assert len(judge.failures) == len(set(judge.failures)), judge.failures
            # Such a preview predates ai's base route as well: its route findings (no action
            # client) are the route cases' subject, not this one's.
            retired = {finding for finding in judge.failures if "shipment: question and action clients: " not in finding}
            missing, extra = expected - retired, retired - expected
            assert not missing and not extra, f'missing {sorted(missing)}; extra {sorted(extra)}'
            print(f'built Debian preview (before the dialog left): exactly its {len(expected)} '
                  'retired-dialog findings: PASS')
            return
        expect_clear(judge.failures, 'built Debian preview')
        print('built Debian preview: shipment PASS')
    finally:
        for tree in trees:
            tree.system.close()


def route_cases(work, clean):
    """The finished disk's route for ai's exact restart request, judged by the image check's word
    for its kind (never by the wrapper on the disk): the standard and the agentic routes pass; a
    wrapper that names the client and then runs anything but ai, a link, a mode, a changed agentic
    client, the other image's route or manifest, an `ai` ahead in PATH, or no word is refused."""
    route = shipguard.action_route
    agentic_client = check.agentic_expected(HEAD)[route.AGENTIC_ACTION]
    assert agentic_client == (ROOT / 'services/agentic/way-action').read_bytes(), 'checkout differs from HEAD'
    record = {route.AGENTIC_RECORD: b'# the agentic package manifest\n'}
    agentic = {name: data for name, data in clean.items() if name != route.BASE_ACTION}
    agentic[route.AI_WRAPPER] = ('mode', 0o755, route.QUESTION_WRAPPER)
    agentic[route.AGENTIC_ACTION] = ('mode', 0o755, agentic_client)
    agentic.update(record)
    expect_clear(judged(disk(work, agentic), work, agentic=True), "the agentic image's route")
    head = route.QUESTION_WRAPPER[:route.QUESTION_WRAPPER.index(b'exec ')]
    named = head + b'export WAY_ACTION_CLIENT=/usr/lib/way-image/way-action\n'
    run = route.QUESTION_WRAPPER[len(head):]
    executable = lambda data: ('mode', 0o755, data)
    swapped = {name: data for name, data in clean.items() if name != route.BASE_ACTION}
    swapped[route.AI_WRAPPER] = executable(route.QUESTION_WRAPPER)
    swapped[route.AGENTIC_ACTION] = executable(agentic_client)
    cases = [
        # (name, disk, change, the builder's word, path of the finding)
        ('names the base client, then exec /bin/true', clean,
         {route.AI_WRAPPER: executable(named + b'exec /bin/true\n')}, False, route.AI_WRAPPER),
        ('names the base client, exits, then runs ai', clean,
         {route.AI_WRAPPER: executable(named + b'exit 0\n' + run)}, False, route.AI_WRAPPER),
        ('runs ai without the launcher', clean,
         {route.AI_WRAPPER: executable(named + b'exec /opt/way-ask/bin/ai "$@"\n')}, False, route.AI_WRAPPER),
        ('overrides the client for ai', clean,
         {route.AI_WRAPPER: executable(named + b'WAY_ACTION_CLIENT=/bin/true ' + run)}, False, route.AI_WRAPPER),
        ('the agentic wrapper with /bin/true', agentic,
         {route.AI_WRAPPER: executable(head + b'exec /bin/true\n')}, True, route.AI_WRAPPER),
        ('the wrapper a link to ai', clean, {route.AI_WRAPPER: ('symlink', '/opt/way-ask/bin/ai')}, False,
         route.AI_WRAPPER),
        ('the wrapper group-writable', clean, {route.AI_WRAPPER: ('mode', 0o775, route.QUESTION_WRAPPER)},
         False, route.AI_WRAPPER),
        ('the base client changed', clean, {route.BASE_ACTION: executable(b'#!/bin/sh\nexec /bin/true\n')},
         False, route.BASE_ACTION),
        ('the base client a link to /bin/true', clean, {route.BASE_ACTION: ('symlink', '/bin/true')}, False,
         route.BASE_ACTION),
        ('the base client not executable', clean, {route.BASE_ACTION: ('mode', 0o644, route.base_client())},
         False, route.BASE_ACTION),
        ('the Ask entry runs /bin/true', clean, {route.ASK_WRAPPER: executable(b'#!/bin/sh\nexec /bin/true\n')},
         False, route.ASK_WRAPPER),
        ('an ai in /usr/local/sbin', clean, {'usr/local/sbin/ai': ('symlink', '/bin/true')}, False,
         'usr/local/sbin/ai'),
        ('the base client on the agentic image', agentic, {route.BASE_ACTION: executable(route.base_client())},
         True, route.BASE_ACTION),
        ('the agentic client replaced by exit 0', agentic,
         {route.AGENTIC_ACTION: executable(b'#!/bin/sh\nexit 0\n')}, True, route.AGENTIC_ACTION),
        ('the agentic client with a line added', agentic,
         {route.AGENTIC_ACTION: executable(agentic_client + b'exit 0\n')}, True, route.AGENTIC_ACTION),
        ('the agentic client a link to /bin/true', agentic, {route.AGENTIC_ACTION: ('symlink', '/bin/true')},
         True, route.AGENTIC_ACTION),
        ('the agentic image without its manifest', {k: v for k, v in agentic.items() if k != route.AGENTIC_RECORD},
         {}, True, route.AGENTIC_RECORD),
        ('a standard image swapped to the agentic wrapper and client', swapped, {}, False, route.BASE_ACTION),
        ('a standard image swapped to the agentic route with its manifest', swapped, record, False,
         route.AGENTIC_RECORD),
        ('the agentic wrapper without its client (the preview a reader saw fail)',
         {name: data for name, data in clean.items() if name != route.BASE_ACTION},
         {route.AI_WRAPPER: executable(route.QUESTION_WRAPPER)}, False, route.BASE_ACTION),
        ('the standard image with no word for its kind', clean, {}, None, route.AI_WRAPPER),
        ('the agentic image with no word for its kind', agentic, {}, None, route.AI_WRAPPER),
    ]
    for name, base, change, word, path in cases:
        findings = judged(disk(work, dict(base, **change)), work, agentic=word)
        assert any(f"question and action clients: /{path}:" in finding for finding in findings), (name, findings)
    missing = {name: data for name, data in clean.items() if name != route.AI_WRAPPER}
    findings = judged(disk(work, missing), work)
    assert any(f"question and action clients: /{route.AI_WRAPPER}: missing" in finding for finding in findings), findings
    owned = owner_cases(work, clean, agentic)
    folders = folder_cases(work, clean, agentic)
    print(f"shipguard: question and action clients: standard and agentic pass, {len(cases) + 1 + owned + folders} "
          'bypasses refused: PASS')


def route_findings(files, work, word):
    return [finding for finding in judged(disk(work, files), work, agentic=word) if "question and action clients: " in finding]


def folder_cases(work, clean, agentic):
    """Every folder on the way to a route file (the root among them) must be a real folder owned by
    0:0 that neither its group nor others may write: each planted alone on a disk whose route files
    are the project's bytes, mode and owner, and refused by exactly its one finding; a folder
    turned into a link is refused once, the folders under it not judged again; an empty
    /usr/local/sbin owned by root passes, one another account owns or may write is refused."""
    route = shipguard.action_route
    count = 0
    for base, word, client, other in ((clean, False, 'usr/lib/way-image', 'usr/lib/way-agentic'),
                                      (agentic, True, 'usr/lib/way-agentic', 'usr/lib/way-image')):
        expect_clear(route_findings(base, work, word), f'the route folders as root makes them ({word})')
        on_way = [folder for folder in route.FOLDERS if folder not in (other, 'usr/local/sbin')]
        plants = [(folder, plant) for folder in on_way for plant in ((1000, 1000, 0o755), (0, 0, 0o775))]
        plants += [(folder, plant) for folder in ('', 'usr/local/bin', client)
                   for plant in ((0, 1000, 0o755), (65536, 0, 0o755), (0, 0, 0o757), (0, 0, 0o1777))]
        # A folder that is not there but would hold a route (PATH's folder ahead of the wrapper's,
        # the other image's client folder): made with the wrong owner or mode, refused.
        plants += [(folder, plant) for folder in ('usr/local/sbin', other)
                   for plant in ((1000, 1000, 0o755), (0, 0, 0o777))]
        for folder, (uid, gid, mode) in plants:
            findings = route_findings(dict(base, **{folder: ('folder', uid, gid, mode)}), work, word)
            wanted = (f"shipment: question and action clients: /{folder}: owner {uid}:{gid}, not 0:0" if (uid, gid) != (0, 0)
                      else f"shipment: question and action clients: /{folder}: mode {mode:04o}, writable by its group or others")
            assert len(findings) == 1 and findings[0].startswith(wanted), (word, folder, uid, gid, oct(mode), findings)
            count += 1
        for folder in ('usr/local/sbin', other):
            expect_clear(route_findings(dict(base, **{folder: ('folder', 0, 0, 0o755)}), work, word),
                         f'/{folder} there, empty, 0755 and root\'s ({word})')
        # A folder on the way turned into a link to a folder that holds the same files.
        for folder in ('usr/local', 'usr/local/bin', client, 'usr/lib/way-desktop'):
            real = folder + '.real'
            moved = {(real + name[len(folder):] if name.startswith(folder + '/') else name): data
                     for name, data in base.items()}
            moved[folder] = ('symlink', real.rsplit('/', 1)[-1])
            findings = route_findings(moved, work, word)
            folder_findings = [finding for finding in findings if 'a folder on the way' in finding]
            assert folder_findings == [f"shipment: question and action clients: /{folder}: not a real folder (a folder on the "
                                       "way to the question and action clients)"], (word, folder, findings)
            assert all(': missing (' in finding for finding in findings if finding not in folder_findings), findings
            count += 1
    return count


def owner_cases(work, clean, agentic):
    """Every route file must be root's (0:0) on the disk: the project's bytes and mode 0755 owned by
    an ordinary account, or by root with another group, or with an id whose low 16 bits are 0, are
    refused, each alone and by exactly its owner; so is a disk as mke2fs -d makes it from an
    ordinary account's files."""
    route = shipguard.action_route
    standard_files = (route.AI_WRAPPER, route.ASK_WRAPPER, route.BASE_ACTION)
    agentic_files = (route.AI_WRAPPER, route.ASK_WRAPPER, route.AGENTIC_ACTION)
    count = 0
    for base, word, names in ((clean, False, standard_files), (agentic, True, agentic_files)):
        for name in names:
            for owner in ((1000, 1000), (0, 1000), (1000, 0), (65536, 0), (0, 65536)):
                data = base[name]
                files = dict(base, **{name: ('owner', *owner, 0o755, data[-1] if isinstance(data, tuple) else data)})
                findings = [finding for finding in judged(disk(work, files), work, agentic=word)
                            if "question and action clients: " in finding]
                wanted = f"shipment: question and action clients: /{name}: owner {owner[0]}:{owner[1]}, not 0:0"
                assert len(findings) == 1 and findings[0].startswith(wanted), (name, owner, word, findings)
                count += 1
    if os.getuid() != 0:
        account = f'{os.getuid()}:{os.getgid()}'
        for base, word, names in ((clean, False, standard_files), (agentic, True, agentic_files)):
            findings = judged(disk(work, base, root_owned=False), work, agentic=word)
            for name in names:
                assert any(f"question and action clients: /{name}: owner {account}, not 0:0" in finding
                           for finding in findings), (name, word, findings)
            count += 1
    return count


def main():
    if 'WL_TOOLROOT' not in os.environ and not (ROOT / 'local/toolroot-debian').is_dir():
        common = Path(subprocess.check_output(
            ['git', '-C', str(ROOT), 'rev-parse', '--path-format=absolute', '--git-common-dir'],
            text=True).strip())
        os.environ['WL_TOOLROOT'] = str(common.parent / 'local/toolroot-debian')
    scratch = ROOT / 'local/tmp/way-shipguard'
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as temporary:
        work = Path(temporary)
        assert shipguard is check.shipguard
        printed = subprocess.check_output(
            [sys.executable, '-I', '-B', str(ROOT / 'image/packages/shipguard.py'), '--repin'],
            text=True)
        assert 'hang-' + 'probe.conf' not in printed
        assert 'shutdown-' + 'status.conf' not in printed
        proposed = {}
        exec(compile(printed, '<shipguard --repin>', 'exec'), proposed)
        pinned = ('INSTALLER_AST_SHA256', 'WALK_CALLS_SHA256', 'TEST_FILES_TRACKED')
        old_pins = {name: getattr(shipguard, name) for name in pinned}
        try:
            for name in pinned:
                setattr(shipguard, name, proposed[name])
            assert shipguard.private_walk_paths(), 'pasted --repin output did not pass'
        finally:
            for name in pinned:
                setattr(shipguard, name, old_pins[name])
        extension = 'usr/share/gnome-shell/extensions/way-desktop@waylinux/extension.js'
        assert hashlib.sha256((ROOT / 'desktop/extension/extension.js').read_bytes()).hexdigest() == \
            shipguard.PRODUCT_MARKERS[extension][1]
        route = shipguard.action_route
        clean = {'usr/local/bin/way-restart-demo': b'consent demonstration\n',
                 'etc/systemd/system/way-image-restart.service': b'consent demonstration\n',
                 'etc/systemd/system/way-seats-restart@.service': b'consent demonstration\n',
                 'etc/polkit-1/rules.d/50-way-image.rules':
                     ('mode', 0o644, (ROOT / 'image/guest/50-way-image.rules').read_bytes()),
                 # ai's base route as root.sh writes it (image/packages/action_route.py).
                 route.AI_WRAPPER: ('mode', 0o755, route.QUESTION_WRAPPER),
                 route.ASK_WRAPPER: ('mode', 0o755, route.ASK),
                 route.BASE_ACTION: ('mode', 0o755, route.base_client())}
        expect_clear(judged(disk(work, clean), work), 'labelled restart demonstration')
        root_only_rule = dict(clean)
        root_only_rule['etc/polkit-1/rules.d/50-way-image.rules'] = (
            'mode', 0o600, (ROOT / 'image/guest/50-way-image.rules').read_bytes())
        assert any('polkit rule is not readable by polkitd' in finding
                   for finding in judged(disk(work, root_only_rule), work))
        route_cases(work, clean)
        targets = shipguard.private_walk_paths()
        for target in sorted(targets):
            files = dict(clean)
            files[target + ('/present' if target in ('usr/lib/way-image-test', 'var/lib/way-image-test') else '')] = b'private probe\n'
            findings = judged(disk(work, files), work)
            assert any(target in fault for fault in findings), (target, findings)
        for key in sorted(shipguard.private_key_names()):
            findings = judged(disk(work, dict(clean, **{f'tmp/{key}': b'test key'})), work)
            assert any(key in fault for fault in findings), (key, findings)
        for name, files in (
                ('provider key', {'etc/wayllm/keys/primary': b'test key'}),
                ('mock provider', {'etc/wayllm/providers.d/mock.conf': b'name=mock'}),
                ('misplaced mock provider', {'etc/wayllm/mock.conf': b'provider=mock'}),
                ('test credential marker', {'etc/wayllm/fixture.conf': b'key_name = fixture'}),
                ('mock binary marker', {'usr/local/bin/fixture': b'AI MOCK'}),
                ('fault injection file', {'etc/way/fault-inject.conf': b'enabled=1'}),
                ('shipped nonproduct kernel', {'boot/vmlinuz-fixture': b'fault-injection fixture'})):
            findings = judged(disk(work, dict(clean, **files)), work)
            assert findings, f'{name} passed'
        probes = (
            ('linked provider root', {'etc/wayllm': ('symlink', '/var/lib/wl'),
                                      'var/lib/wl/keys/primary': b'credential',
                                      'var/lib/wl/providers.d/provider.conf': b'name=external'}),
            ('linked provider subfolder', {'etc/wayllm/keys': ('symlink', '/var/lib/wl'),
                                           'var/lib/wl/primary': b'credential'}),
            ('link escape', {'etc/wayllm': ('symlink', '../../../outside')}),
            ('reversed fault name', {'etc/way/inject-fault.conf': b'enabled=1'}),
            ('short fault name', {'usr/local/bin/way-failinject': b'echo probe'}),
            ('other folder fault unit', {'etc/systemd/system/way-fault-inject.service': b'[Unit]'}),
            ('other folder fault script', {'usr/lib/way-image-test2/fault-inject.sh': b'echo probe'}),
            ('mock in usr bin', {'usr/bin/way-helper': b'AI MOCK'}),
            ('mock in libexec', {'usr/libexec/way/ask-helper': b'--default mock'}),
            ('pre-recorded setup', {'etc/way/setup': b'owner=fixture'}),
            ('large mock file', {'usr/local/bin/padded': b'x' * (1024 * 1024 + 7) + b'AI MOCK'}),
            ('renamed PEM key', {'tmp/db-sign.key': b'-----BEGIN ' + b'RSA PRIVATE KEY-----\nabc\n'}),
            ('changed extension exception', {
                'usr/share/gnome-shell/extensions/way-desktop@waylinux/extension.js': b'AI MOCK'}),
            ('changed MIME exception', {'usr/share/mime/magic': b'-----BEGIN ' + b'PRIVATE KEY-----'}),
            ('changed manifest exception', {'etc/way/image-manifest': b'provider_mock'}),
        )
        for name, files in probes:
            findings = judged(disk(work, dict(clean, **files)), work)
            assert findings, f'{name} passed'
            assert len(findings) == len(set(findings)), (name, findings)
        # The retired desktop approval dialog: its program, unit, socket and runtime folder are
        # refused under any name; the Ask Bar's own way-desktop names and the trusted prompt pass.
        extension = {f'usr/share/gnome-shell/extensions/way-desktop@waylinux/{name}': data
                     for name, data in shipguard._extension_files().items()}
        extension['usr/share/gnome-shell/extensions/way-desktop@waylinux/schemas/gschemas.compiled'] = b'GVariant'
        ask_bar = {**extension,
                   'usr/lib/systemd/system/way-ask.service': b'[Service]\nRuntimeDirectory=way-ask way-desktop-ask:alias\n'
                                                            b'# RuntimeDirectory=way-desktop\n'
                                                            b'StateDirectory=way-ask/way-desktop\n',
                   'usr/lib/systemd/system-generators/way-generator': b'#!/bin/sh\n',
                   'var/lib/dpkg/info/fixture.md5sums': hashlib.md5(b'#!/bin/sh\n').hexdigest().encode()
                                                        + b'  usr/lib/systemd/system-generators/way-generator\n',
                   'etc/tmpfiles.d/way-desktop-ask.conf': b'd /run/way-desktop-ask 0755 root root -\n',
                   'usr/lib/way-prompt/card.js': b'// trusted screen consent card\n',
                   # Same-prefix names whose match would end at one scan window's end, or
                   # begin at the next window's start, with the deciding neighbour outside it.
                   'usr/share/doc/fixture/README': (b'x' * (1024 * 1024 - 28) +
                                                    b'\nway-desktop-session.service-extra\n'),
                   'usr/share/doc/fixture/NEWS': (b'y' * (1024 * 1024 - 257) +
                                                  b'xway-desktop-presenter\n' + b'z' * 4096)}
        expect_clear(judged(disk(work, dict(clean, **ask_bar)), work), 'Ask Bar and trusted prompt names')
        extension_root = 'usr/share/gnome-shell/extensions/way-desktop@waylinux'
        locked_file = dict(clean, **ask_bar)
        locked_file[f'{extension_root}/extension.js'] = (
            'mode', 0o600, extension['usr/share/gnome-shell/extensions/way-desktop@waylinux/extension.js'])
        assert any('extension file is not readable by desktop users' in finding
                   for finding in judged(disk(work, locked_file), work))
        locked_schema = dict(clean, **ask_bar)
        locked_schema[f'{extension_root}/schemas'] = ('folder', 0, 0, 0o700)
        for creation_umask in (0o002, 0o077):
            old_umask = os.umask(creation_umask)
            try:
                tree = disk(work, locked_schema)
            finally:
                os.umask(old_umask)
            entry = shipguard._lookup(tree.system, f'{extension_root}/schemas')
            assert entry is not None
            schema = tree.system.inode(entry[0])
            assert (schema.uid, schema.gid, schema.mode & 0o777) == (0, 0, 0o700), \
                (oct(creation_umask), schema.uid, schema.gid, oct(schema.mode))
            findings = judged(tree, work)
            assert any('extension directory is not readable by desktop users' in finding
                       for finding in findings), (oct(creation_umask), findings)
        elf = b'\x7fELF' + bytes(60)
        for name, files, expected in (
                ('old program', {'usr/lib/way-w1/way-desktop-presenter': b'old dialog'}, 'dialog is installed'),
                ('old unit drop-in', {'etc/systemd/system/way-desktop-session.service.d/x.conf': b'[Service]\n'},
                 'dialog is installed'),
                ('old unit link', {'etc/systemd/system/way-desktop-presenter.service':
                                   ('symlink', '/usr/lib/systemd/system/way-prompt.service')}, 'dialog is installed'),
                ('old socket file', {'run/way-desktop/presenter.sock': b''}, 'dialog is installed'),
                ('package list', {'var/lib/dpkg/info/fixture.list': b'/usr/lib/way-w1/way-desktop-presenter\n'},
                 'package lists old desktop approval dialog'),
                ('renamed client', {'usr/share/gnome-shell/extensions/way-desktop@waylinux/client.mjs':
                                    b"connect('/run/way-desktop/presenter.sock')\n"}, 'approval socket'),
                ('socket at sentence end', {'usr/share/doc/fixture/README':
                                            b'Connect to /run/way-desktop/presenter.sock.\n'}, 'approval socket'),
                ('socket after NUL and invalid UTF-8', {'usr/lib/way-desktop/renamed':
                                                        b'#!/bin/sh\n\xff\0connect /run/way-desktop/presenter.sock\n'},
                 'approval socket'),
                ('socket across the chunk bound', {'usr/lib/way-desktop/renamed':
                                                   b'#!/bin/sh\n' + b'x' * (1024 * 1024 - 20) +
                                                   b'/run/way-desktop/presenter.sock\n'}, 'approval socket'),
                ('runtime folder', {'etc/systemd/system/renamed.service':
                                    b'[Service]\nRuntimeDirectory=way-w1 way-desktop\n'}, 'runtime directory'),
                ('temporary-files folder', {'etc/tmpfiles.d/renamed.conf': b'd /var/run/way-desktop 0755 root root -\n'},
                 'temporary-files path'),
                ('renamed program', {'usr/local/bin/renamed': elf + b'way-desktop-presenter\0'},
                 'interface in a program'),
                # A setting is judged by its whole logical line, however long, and at a link's target.
                ('runtime after 1 MiB of padding', {'etc/systemd/system/renamed.service':
                                                    b'[Service]\nRuntimeDirectory=' + b' ' * (1024 * 1024) +
                                                    b'way-desktop\n'}, 'runtime directory'),
                ('temporary-files folder after 1 MiB of padding', {'etc/tmpfiles.d/renamed.conf':
                                                                   b'd' + b' ' * (1024 * 1024) +
                                                                   b'/run/way-desktop 0755 root root -\n'},
                 'temporary-files path'),
                ('runtime on a continuation line', {'usr/lib/systemd/system/renamed.service':
                                                    b'[Service]\nRuntimeDirectory=way-w1 \\\n  way-desktop/sub\n'},
                 'runtime directory'),
                ('runtime in a linked unit', {'etc/systemd/system/renamed.service':
                                              ('symlink', '/usr/lib/renamed/renamed.service'),
                                              'usr/lib/renamed/renamed.service':
                                              b'[Service]\nRuntimeDirectory=way-desktop\n'}, 'runtime directory'),
                ('oversized unit', {'etc/systemd/system/huge.service': b'#' * (4 * 1024 * 1024 + 1)},
                 'too large to judge'),
                # A package's file is no exemption from the retired-interface check.
                ('package-owned client', {'usr/lib/renamed/client': b"connect('/run/way-desktop/presenter.sock')\n",
                                          'var/lib/dpkg/info/renamed.md5sums':
                                          hashlib.md5(b"connect('/run/way-desktop/presenter.sock')\n").hexdigest().encode()
                                          + b'  usr/lib/renamed/client\n'}, 'approval socket'),
                # Extensions: only ours, only its tracked bytes, and no modal dialog anywhere.
                ('modal dialog in our extension', {**extension,
                                                   'usr/share/gnome-shell/extensions/way-desktop@waylinux/extension.js':
                                                   b"import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';\n"},
                 'modal dialog'),
                ('changed byte of our extension', {**extension,
                                                   'usr/share/gnome-shell/extensions/way-desktop@waylinux/stylesheet.css':
                                                   b'.way-ask {}\n'}, 'differs from its tracked bytes'),
                ('untracked file in our extension', {**extension,
                                                     'usr/share/gnome-shell/extensions/way-desktop@waylinux/consent.js':
                                                     b'// approval\n'}, 'does not track'),
                ('another extension', {'usr/local/share/gnome-shell/extensions/consent@example/extension.js':
                                       b'// Ask\n'}, 'extension that is not ours'),
                ('modal dialog in a user extension', {'etc/skel/.local/share/gnome-shell/extensions/x@y/ui.js':
                                                      b'new ModalDialog.ModalDialog()\n'}, 'modal dialog'),
                # systemd's own syntax (systemd.syntax(7), systemd.exec(5), tmpfiles.d(5)).
                ('continuation across a comment', {'etc/systemd/system/renamed.service':
                                                   b'[Service]\nRuntimeDirectory=way-w1 \\\n# note\n  way-desktop\n'},
                 'runtime directory'),
                ('escaped hyphen', {'etc/systemd/system/renamed.service':
                                    b'[Service]\nRuntimeDirectory=way\\x2ddesktop\n'}, 'runtime directory'),
                ('quoted entry', {'etc/systemd/system/renamed.service':
                                  b'[Service]\nRuntimeDirectory="way-desktop"\n'}, 'runtime directory'),
                ('unit name specifier', {'etc/systemd/system/desktop.service':
                                         b'[Service]\nRuntimeDirectory=way-%N\n'}, 'runtime directory'),
                ('full name and prefix specifiers', {'etc/systemd/system/way.service':
                                                     b'[Service]\nRuntimeDirectory=%p-desktop %n.d\n'},
                 'runtime directory'),
                ('instance specifier', {'usr/lib/systemd/system/x@.service': b'[Service]\nRuntimeDirectory=%i\n',
                                        'etc/systemd/system/x@way-desktop.service':
                                        ('symlink', '/usr/lib/systemd/system/x@.service')}, 'runtime directory'),
                ('runtime specifier', {'etc/systemd/system/renamed.service':
                                       b'[Service]\nRuntimeDirectory=%t/way-desktop\n'}, 'runtime directory'),
                ('colon form', {'etc/systemd/system/renamed.service':
                                b'[Service]\nRuntimeDirectory=way-desktop:alias\n'}, 'runtime directory'),
                ('colon form, second part', {'etc/systemd/system/renamed.service':
                                             b'[Service]\nRuntimeDirectory=alias:way-desktop\n'}, 'runtime directory'),
                ('state directory', {'etc/systemd/system/renamed.service':
                                     b'[Service]\nStateDirectory=way-desktop\n'}, 'state, cache, log'),
                ('drop-in', {'etc/systemd/system/renamed.service.d/x.conf':
                             b'[Service]\nRuntimeDirectory=./way-desktop/sub\n'}, 'runtime directory'),
                ('unit named way-desktop', {'etc/systemd/system/way-desktop.service': b'[Service]\n'}, 'unit name'),
                ('presenter unit template', {'usr/lib/systemd/system/way-desktop-presenter@.service': b'[Service]\n'},
                 'unit name'),
                ('drop-in of a way-desktop unit', {'etc/systemd/system/way-desktop-x.service.d/x.conf':
                                                   b'[Service]\n'}, 'unit name'),
                ('user unit in a home', {'home/user/.config/systemd/user/renamed.service':
                                         b'[Service]\nRuntimeDirectory=way-desktop\n'}, 'runtime directory'),
                ('escaped temporary-files path', {'etc/tmpfiles.d/renamed.conf':
                                                  b'd "/run/way\\x2ddesktop" 0755 root root -\n'},
                 'temporary-files path'),
                ('temporary-files specifier', {'usr/lib/tmpfiles.d/renamed.conf':
                                               b'd %t/way-desktop 0755 root root -\n'}, 'temporary-files path'),
                ('temporary-files path to simplify', {'etc/tmpfiles.d/renamed.conf':
                                                      b'd /run//./way-desktop/sub 0755 root root -\n'},
                 'temporary-files path'),
                # Folders resolved inside the root, links and generators.
                ('unit folder replaced by a link', {'usr/local/lib/systemd/system': ('symlink', '/opt/units'),
                                                    'opt/units/renamed.service':
                                                    b'[Service]\nRuntimeDirectory=way-desktop\n'}, 'runtime directory'),
                ('tmpfiles folder replaced by a link', {'usr/local/lib/tmpfiles.d': ('symlink', '../../../opt/tmp'),
                                                        'opt/tmp/renamed.conf': b'd /run/way-desktop 0755 - - -\n'},
                 'temporary-files path'),
                ('extension folder replaced by a link', {'usr/local/share/gnome-shell/extensions':
                                                         ('symlink', '/opt/ext'),
                                                         'opt/ext/other@x/extension.js': b'// other\n'},
                 'extension that is not ours'),
                ('unit folder link leaving the root', {'usr/local/lib/systemd/system':
                                                       ('symlink', '../../../../../../outside')}, 'escapes root'),
                ('generator from no package', {'usr/lib/systemd/system-generators/renamed': b'#!/bin/sh\n'},
                 'generator not a package'),
                ('generator a package lists with other bytes', {
                    'usr/lib/systemd/system-generators/renamed': b'#!/bin/sh\nchanged\n',
                    'var/lib/dpkg/info/renamed.md5sums': hashlib.md5(b'#!/bin/sh\n').hexdigest().encode()
                    + b'  usr/lib/systemd/system-generators/renamed\n'}, 'generator not a package'),
                ('generator folder replaced by a link', {'etc/systemd/system-generators': ('symlink', '/opt/gen'),
                                                         'opt/gen/renamed': b'#!/bin/sh\n'}, 'generator not a package')):
            findings = judged(disk(work, dict(clean, **files)), work)
            assert any(expected in finding for finding in findings), (name, findings)
        assert shipguard.staged_source_prefix() == 'src'
        manifest = (b'format=1\n' + b'0' * 64 + b'  '
                    + shipguard.staged_source_prefix().encode() + b'/services/broker/provider_mock.c\n')
        expect_clear(judged(disk(work, dict(clean, **{'etc/way/image-manifest': manifest})), work),
                     'current builder manifest')
        assert judged(disk(work, dict(clean, **{'etc/way/image-manifest': manifest + manifest})), work), \
            'a duplicate source-list marker passed'
        gdm = 'etc/gdm3/daemon.conf'
        gdm_status = (b'Package: gdm3\nStatus: install ok installed\nConffiles:\n '
                      b'/etc/gdm3/daemon.conf ' + b'0' * 32 + b'\n\n')
        good_gdm = {'var/lib/dpkg/status': gdm_status, gdm: shipguard.gdm_edit_bytes()}
        expect_clear(judged(disk(work, dict(clean, **good_gdm)), work), 'builder GDM edit')
        bad_gdm = dict(good_gdm, **{gdm: b'AI MOCK\nkey_name = fixture\n'})
        assert any('edited Debian conffile' in finding
                   for finding in judged(disk(work, dict(clean, **bad_gdm)), work))
        forged_status = b'Package: sample\nDescription: prose\n /usr/bin/way-helper\n\n'
        assert judged(disk(work, dict(clean, **{'var/lib/dpkg/status': forged_status,
                                                'usr/bin/way-helper': b'AI MOCK'})), work), \
            'a non-Conffiles status line hid a marker'
        for source_file, target in (
                ('tests/way-image/kiosk-probe.service', 'etc/systemd/system/renamed-kiosk.service'),
                ('tests/way-image/flush-at-stop.sh', 'usr/lib/way-test/renamed-flush'),
                ('tests/way-image/' + 'hang-' + 'probe.conf', 'etc/sysctl.d/99-renamed.conf')):
            data = (ROOT / source_file).read_bytes()
            findings = judged(disk(work, dict(clean, **{target: data})), work)
            assert any('private walk source bytes' in item for item in findings), (target, findings)
        # Any new install shape must fail closed before the bounded interpreter
        # can overlook a write; source suffixes and call syntax are irrelevant.
        source = shipguard.WALK.read_text()
        assert shipguard.private_walk_paths(source + '\nUNRELATED_TEST_NOTE = 1\n')
        def refused_walk(changed, label, structural=False):
            try:
                shipguard.private_walk_paths(changed)
            except ValueError as error:
                message = str(error)
                assert ('unapproved walk' in message if structural else
                        'unapproved walk' in message or 'unresolved private walk' in message), (label, error)
            else:
                raise AssertionError(f'{label} escaped the structural control')

        prefix = '_'.join(('HANG', 'PROBE'))
        anchor = (f'install_dropin(debugfs, volume, {prefix}_SOURCE, '
                  f'{prefix}_DIR, {prefix}_DROPIN)')
        for suffix, destination in (('rules', '/etc/udev/rules.d/zz-new.rules'),
                                    ('timer', '/etc/systemd/system/zz-new.timer'),
                                    ('sh', '/etc/profile.d/zz-new.sh')):
            declaration = (f"\nNEW_SOURCE = ROOT / 'tests/way-image/new-probe.{suffix}'\n"
                           f"NEW_DIR = '{destination.rsplit('/', 1)[0]}'\n"
                           f"NEW_DROPIN = '{destination}'\n")
            changed = declaration + source.replace(anchor, anchor + '\n            '
                                                   'install_dropin(debugfs, volume, NEW_SOURCE, NEW_DIR, NEW_DROPIN)', 1)
            refused_walk(changed, f'new {suffix} drop-in')
        changed = source + "\ndef install_third_probe(debugfs, volume):\n    subprocess.run([str(debugfs), '-w', '-R', f'write {ROOT / \"tests/way-prompt/new-probe.py\"} /usr/lib/way-prompt/third-probe.py', volume])\n"
        refused_walk(changed, 'third installer')
        insert = "        for command in commands:\n            subprocess.run([str(debugfs), '-w', '-R', command, volume], check=True, capture_output=True)"
        mutations = {
            'argv variable': "argv = [str(debugfs), '-w', '-R', f'write {ROOT / \"tests/way-image/zz-probe.sh\"} /etc/profile.d/zz-probe.sh', volume]\n        subprocess.run(argv)",
            'nested helper': "def put(command):\n            subprocess.run([str(debugfs), '-w', '-R', command, volume])\n        put(f'write {ROOT / \"tests/way-image/zz-probe.path\"} /etc/systemd/system/zz-probe.path')",
            'debugfs command file': "commands_file = work / 'commands.txt'\n        commands_file.write_text(f'write {ROOT / \"tests/way-image/zz-probe.path\"} /etc/systemd/system/zz-probe.path\\n')\n        subprocess.run([str(debugfs), '-w', '-f', str(commands_file), volume])",
            'check_call': "subprocess.check_call([str(debugfs), '-w', '-R', f'write {ROOT / \"tests/way-image/zz-probe.sh\"} /etc/profile.d/zz-probe.sh', volume])",
        }
        for label, snippet in mutations.items():
            changed = source.replace(insert, '        ' + snippet + '\n' + insert, 1)
            assert changed != source, label
            refused_walk(changed, label)
        prefix = '_'.join(('SHUTDOWN', 'STATUS'))
        changed = source.replace(f'{prefix}_DROPIN = {prefix}_DIR +',
                                 f'{prefix}_DROPIN = dynamic_target() +', 1)
        refused_walk(changed, 'dynamic target')
        main_anchor = '    probe = install_with_kiosk_probe(medium, disk, run)'
        for label, snippet in (
                ('subprocess call alias', '    run_tool = subprocess.run\n    run_tool([])'),
                ('subprocess module alias', '    sp = subprocess\n    sp.run([])'),
                ('os spawn', "    os.posix_spawn('/bin/true', ['true'], {})"),
                ('computed os system', "    getattr(os, 'sys' + 'tem')('debug' + 'fs')"),
                ('new desktop disk helper', '    desktop.zz(disk)'),
                ('nested desktop os system', "    desktop.os.system('debug' + 'fs -w')"),
                ('nested desktop subprocess getattr', "    getattr(desktop.subprocess, 'run')([])"),
                ('QMP method', '    desktop.QMP(x).zz(disk)'),
                ('os popen', "    os.popen('debug' + 'fs -w')"),
                ('functools partial', '    functools.partial(subprocess.run)([])'),
                ('functools partial alias',
                 '    run_later = functools.partial\n    run_later(subprocess.run)([])'),
                ('readback helper', '    readback.zz(disk)'),
                ('screens helper', '    screens.zz(disk)'),
                ('phrase image helper', '    phrase_image.zz(disk)')):
            changed = source.replace(main_anchor, snippet + '\n' + main_anchor, 1)
            assert changed != source, label
            refused_walk(changed, label, structural=True)
        keys = shipguard.KEYS.read_text().replace('keys/project.key', 'keys/new.key keys/project.key', 1)
        assert 'new.key' in shipguard.private_key_names(keys)
        tracked = shipguard._tracked_test_names
        try:
            for changed, phrase in ((tracked() | {'new-probe.path'}, "added ['new-probe.path']"),
                                    (tracked() - {'walk.py'}, "removed ['walk.py']")):
                shipguard._tracked_test_names = lambda changed=changed: changed
                findings = judged(disk(work, clean), work)
                assert any(item.startswith('shipment: guard could not judge image:') and
                           phrase in item for item in findings), findings
                diagnostic = io.StringIO()
                with redirect_stderr(diagnostic):
                    try:
                        expect_clear(findings, 'stale inventory')
                    except AssertionError as error:
                        assert phrase in str(error) and '--repin' in str(error), error
                    else:
                        raise AssertionError('stale inventory was not surfaced')
                assert 'shipment:' in diagnostic.getvalue() and '--repin' in diagnostic.getvalue()
        finally:
            shipguard._tracked_test_names = tracked
        for deleted in ('hang-' + 'probe.conf', 'shutdown-' + 'status.conf'):
            names = tracked() - {deleted}
            shipguard._tracked_test_names = lambda names=names: names
            try:
                proposal = io.StringIO()
                with redirect_stdout(proposal):
                    shipguard.repin()
                assert deleted not in proposal.getvalue(), deleted
                applied = {}
                exec(compile(proposal.getvalue(), '<shipguard --repin>', 'exec'), applied)
                assert applied['TEST_FILES_TRACKED'] == names, deleted
            finally:
                shipguard._tracked_test_names = tracked
        # Python's ordinary bytecode and an editor backup are worktree debris,
        # not inputs to the builder's Git-tracked source list.
        cache = shipguard.TEST_FILES / '__pycache__'
        made_cache = not cache.exists()
        cache.mkdir(exist_ok=True)
        try:
            with tempfile.NamedTemporaryFile(prefix='walk.cpython-', suffix='.pyc', dir=cache), \
                    tempfile.NamedTemporaryFile(prefix='walk.py~', dir=shipguard.TEST_FILES):
                assert shipguard.private_walk_paths()
                expect_clear(judged(disk(work, clean), work), 'ignored worktree debris')
        finally:
            if made_cache:
                try:
                    cache.rmdir()
                except OSError:
                    pass  # Another test may have made bytecode in this directory.
        built_preview(work)
    print('shipment guard ext4 fixtures and source self-control: PASS')


if __name__ == '__main__':
    main()
