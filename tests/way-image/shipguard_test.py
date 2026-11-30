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
    payload = sum(len(data) for data in files.values() if not isinstance(data, tuple))
    size = f'{max(8, 2 * payload // (1024 * 1024) + 8)}M'
    made = subprocess.run(['mke2fs', '-q', '-F', '-t', 'ext4', '-d', str(source), str(output), size],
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
            missing, extra = expected - set(judge.failures), set(judge.failures) - expected
            assert not missing and not extra, f'missing {sorted(missing)}; extra {sorted(extra)}'
            print(f'built Debian preview (before the dialog left): exactly its {len(expected)} '
                  'retired-dialog findings: PASS')
            return
        expect_clear(judge.failures, 'built Debian preview')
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
        clean = {'usr/local/bin/way-restart-demo': b'consent demonstration\n',
                 'etc/systemd/system/way-image-restart.service': b'consent demonstration\n',
                 'etc/systemd/system/way-seats-restart@.service': b'consent demonstration\n'}
        expect_clear(judged(disk(work, clean), work), 'labelled restart demonstration')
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
                   'usr/lib/way-desktop/ask': b'#!/bin/sh\nexec /usr/local/bin/ai "$@"\n',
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
