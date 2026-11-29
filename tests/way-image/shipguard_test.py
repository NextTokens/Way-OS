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
from packages import shipguard  # noqa: E402

spec = importlib.util.spec_from_file_location('package_check', ROOT / 'image/packages/check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def disk(work, files):
    """A small ext4 disk populated only with the fixture's root files."""
    source = work / 'source'
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir()
    for name, data in files.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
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
        # A source change is discovered from the walk, while an orphaned new test-only
        # source fails closed until its private-disk path is covered.
        source = shipguard.WALK.read_text()
        changed = source.replace("'/etc/systemd/system/way-kiosk-probe.service'",
                                 "'/etc/systemd/system/way-kiosk-probe.service',\n"
                                 "             '/etc/systemd/system/way-new-probe.service'", 1)
        assert 'etc/systemd/system/way-new-probe.service' in shipguard.private_walk_paths(changed)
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
