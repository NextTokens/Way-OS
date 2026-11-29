#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host ext4 disk controls for the finished image's test-content refusal."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  select the tool root before calling qemu-img
sys.path.insert(0, str(ROOT / 'image'))

spec = importlib.util.spec_from_file_location('package_check', ROOT / 'image/packages/check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
shipguard = check.shipguard


def disk(work, files):
    """A small ext4 disk populated only with the fixture's root files."""
    source = work / 'source'
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir()
    for name, data in files.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, tuple):
            assert data[0] == 'symlink'
            path.symlink_to(data[1])
        else:
            path.write_bytes(data)
    output = work / 'fixture.ext4'
    output.unlink(missing_ok=True)
    made = subprocess.run(['mke2fs', '-q', '-F', '-t', 'ext4', '-d', str(source), str(output), '8M'],
                          capture_output=True, text=True)
    assert made.returncode == 0, made.stderr
    return check.Tree(output)


def judged(tree, work):
    judge = check.Judge.__new__(check.Judge)
    judge.failures = []
    judge.work = work
    try:
        judge.shipment([tree])
        return judge.failures
    finally:
        tree.system.close()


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
        judge.shipment(trees)
        assert not judge.failures, judge.failures
        print('built Debian preview: shipment PASS')
    finally:
        for tree in trees:
            tree.system.close()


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
        clean = {'usr/local/bin/way-restart-demo': b'consent demonstration\n',
                 'etc/systemd/system/way-image-restart.service': b'consent demonstration\n',
                 'etc/systemd/system/way-seats-restart@.service': b'consent demonstration\n'}
        assert not judged(disk(work, clean), work), 'labelled restart demonstration was refused'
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
        for source_file, target in (
                ('tests/way-image/kiosk-probe.service', 'etc/systemd/system/renamed-kiosk.service'),
                ('tests/way-image/flush-at-stop.sh', 'usr/lib/way-test/renamed-flush'),
                ('tests/way-image/' + 'hang-' + 'probe.conf', 'etc/sysctl.d/99-renamed.conf')):
            data = (ROOT / source_file).read_bytes()
            findings = judged(disk(work, dict(clean, **{target: data})), work)
            assert any('private walk source bytes' in item for item in findings), (target, findings)
        # Valid source changes are discovered regardless of suffix, folder or installer name.
        source = shipguard.WALK.read_text()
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
            assert destination.lstrip('/') in shipguard.private_walk_paths(changed)
        changed = source + "\ndef install_third_probe(debugfs, volume):\n    subprocess.run([str(debugfs), '-w', '-R', f'write {ROOT / \"tests/way-prompt/new-probe.py\"} /usr/lib/way-prompt/third-probe.py', volume])\n"
        assert 'usr/lib/way-prompt/third-probe.py' in shipguard.private_walk_paths(changed)
        prefix = '_'.join(('SHUTDOWN', 'STATUS'))
        changed = source.replace(f'{prefix}_DROPIN = {prefix}_DIR +',
                                 f'{prefix}_DROPIN = dynamic_target() +', 1)
        try:
            shipguard.private_walk_paths(changed)
        except ValueError as error:
            assert 'unresolved private walk' in str(error), error
        else:
            raise AssertionError('unresolved walk target passed')
        keys = shipguard.KEYS.read_text().replace('keys/project.key', 'keys/new.key keys/project.key', 1)
        assert 'new.key' in shipguard.private_key_names(keys)
        candidates = work / 'candidates'
        candidates.mkdir()
        (candidates / 'new-probe.service').write_text('[Unit]\nDescription=Test-only probe\n')
        original = shipguard.TEST_FILES
        shipguard.TEST_FILES = candidates
        try:
            try:
                shipguard.private_walk_paths()
            except ValueError as error:
                assert 'unclassified test-only walk source' in str(error), error
            else:
                raise AssertionError('new test-only source escaped the self-control')
        finally:
            shipguard.TEST_FILES = original
        built_preview(work)
    print('shipment guard ext4 fixtures and source self-control: PASS')


if __name__ == '__main__':
    main()
