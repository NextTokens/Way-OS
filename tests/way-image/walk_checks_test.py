#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side test of the image walk's consent-claim and answer-unit checks.

    python3 tests/way-image/walk_checks_test.py

The guest outputs below are the journal lines of real Secure Boot walks on the
unfixed image (local/tmp/explore-sbflake, wave 12): run22 lost an approved card
when the session loop tore its session down; run21 passed, but its prompt was
refused one poll made before its nomination; run20 booted with way-ask.service
failed at 226/NAMESPACE. Each case feeds them to the walk's
checks through a stand-in guest shell. No guest is started.

The shutdown status switch (WL_WALK_SHUTDOWN_STATUS, shutdown_status_cases): on a made-up private
disk (GPT with EFI, boot and root partitions, the root an ext4 made here), the walk's own
install_flush_at_stop runs with the tool root's qemu-img and debugfs. Off, it makes exactly the
fixed list of steps it made before the switch existed and the disk has no drop-in; on, the same
steps and then only the drop-in's, which is read back from the disk, root-owned and 0644, with the
source's bytes; a value other than 1, 0 or empty is refused before the disk is touched. No file
outside tests/ and docs/ names the drop-in or the switch (the image builds never see it), status
lines add no console fault, and a power-off that did not end fails with the same line either way.
The hang probe switch (WL_WALK_HANG_PROBE, hang_probe_cases): the same for its sysctl drop-in, both
switches together, install() refusing a bad value of either before it makes the target, and the
SysRq keys sent through a stand-in QMP on a power-off that did not end, with the switch on, only.
"""
import contextlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's sfdisk, qemu-img, debugfs
spec = importlib.util.spec_from_file_location('image_walk', ROOT / 'tests/way-image/walk.py')
walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(walk)

RUN22_PLANE = '[agentd] consent approve: corr=39 task=1 actor_pid=2257 result=0\n'
RUN22_SESSION = ('[way-session] session uid=1000 serial=19339 prompt_pid=2257\n'
                 '[way-session] session ended\n'
                 '[way-session] session uid=1000 serial=57279 prompt_pid=4877\n')
RUN21_PLANE = ('[agentd] consent approve: corr=39 task=1 actor_pid=2292 result=0\n'
               '[agentd] consent begin: corr=39 task=1 raiser_pid=991 asker_pid=4272\n')
RUN21_SESSION = '[way-session] session uid=1000 serial=19171 prompt_pid=2292\n'
# run21 as recorded: its prompt polled before way-session had nominated it.
RUN21_EARLY = ('[agentd] DENY CONSENT_NEXT target=0 sender_pid=2292: not the card\'s raiser '
               'or the nominated consent prompt\n')


def units(broker=('active', 'success', '0'), ask=('active', 'success', '0')):
    def block(unit, state):
        return f'Id={unit}\nActiveState={state[0]}\nResult={state[1]}\nNRestarts={state[2]}\n'
    return block('wayllm-broker.service', broker) + '\n' + block('way-ask.service', ask) + \
        '\nWAY-CMD-9:0\n'


class Shell(walk.Boot):
    """A guest shell that answers from canned outputs (first matching key)."""
    def __init__(self, outputs):
        self.outputs = outputs
        self.commands = []

    def command(self, command, expected=0, timeout=30):
        self.commands.append(command)
        for key, value in self.outputs.items():
            if key in command:
                return value
        return ''


def expect_failure(name, check, *words):
    try:
        check()
    except AssertionError as error:
        missing = [w for w in words if w not in str(error)]
        if missing:
            raise SystemExit(f'walk-checks: FAIL {name}: message lacks {missing}: {error}')
        print(f'walk-checks: PASS {name}: {error}')
        return
    raise SystemExit(f'walk-checks: FAIL {name}: the check passed')


def expect_pass(name, check):
    check()
    print(f'walk-checks: PASS {name}')


def main():
    run22 = Shell({'way-w1-plane': RUN22_PLANE, 'way-image-session': RUN22_SESSION})
    expect_failure('run22 lost claim', run22.consent_claimed,
                   'corr=39', 'never claimed', 'torn down')
    run21 = Shell({'way-w1-plane': RUN21_PLANE, 'way-image-session': RUN21_SESSION})
    expect_pass('run21 claimed, one session', run21.consent_claimed)
    early = Shell({'way-w1-plane': RUN21_EARLY + RUN21_PLANE, 'way-image-session': RUN21_SESSION})
    expect_failure('run21 as recorded: the prompt polled before its nomination',
                   early.consent_claimed, 'refused 1 CONSENT_NEXT')
    restarted = Shell({'way-w1-plane': RUN21_PLANE, 'way-image-session': RUN22_SESSION})
    expect_failure('claimed but the session was restarted', restarted.consent_claimed,
                   'started 2 and ended 1')
    none = Shell({'way-w1-plane': '', 'way-image-session': RUN21_SESSION})
    expect_failure('no approval at all', none.consent_claimed, 'no approved card')

    run20 = Shell({'systemctl show': units(ask=('failed', 'exit-code', '0'))})
    expect_failure('run20 way-ask failed at start-up', lambda: run20.answer_units('first boot'),
                   'way-ask.service', 'failed')
    healed = Shell({'systemctl show': units(ask=('active', 'success', '1'))})
    expect_failure('a restart that hid a failure', lambda: healed.answer_units('returning boot'),
                   'way-ask.service', "'1'")
    missing = Shell({'systemctl show': 'Id=wayllm-broker.service\nActiveState=active\n'})
    expect_failure('a unit missing from the reply', lambda: missing.answer_units('first boot'),
                   'wayllm-broker.service')
    healthy = Shell({'systemctl show': units()})
    expect_pass('both answer units healthy', lambda: healthy.answer_units('first boot'))
    assert any('is-system-running --wait' in c for c in healthy.commands), \
        'the unit check must wait for the boot to settle'
    ai_setup_cases()
    font_cases()
    shutdown_status_cases()
    hang_probe_cases()
    print('walk-checks: PASS')


def font_cases():
    """The glyph comparisons in the walked image's own UI font (walk.guest_ui_font)."""
    def check(name, condition):
        if not condition:
            raise SystemExit(f'walk-checks: FAIL {name}')
        print(f'walk-checks: PASS {name}')
    image = walk.phrase_image
    saved = list(image.FONTS)
    try:
        image.FONTS[:] = ['DejaVuSans.ttf']
        check('fonts: DejaVu Sans alone is compared at the exact size, as before',
              image._candidates(27) == [('DejaVuSans.ttf', 27)])
        image.use_font('/x/AdwaitaSans-Regular.ttf')
        check('fonts: an added font comes first; then every font is tried within two sizes',
              image._candidates(27) == [('/x/AdwaitaSans-Regular.ttf', s) for s in range(25, 30)]
              + [('DejaVuSans.ttf', s) for s in range(25, 30)])
    finally:
        image.FONTS[:] = saved
    schema = ('<key name="font-name" type="s">\n      <default>\'Adwaita Sans 11\'</default>\n'
              '      <summary>Default font</summary>')
    match = walk.UI_FONT_DEFAULT.search(schema)
    check('fonts: GNOME\'s default font family is read from its schema', bool(match) and match[1] == 'Adwaita Sans')
    check('fonts: another key is not it', not walk.UI_FONT_DEFAULT.search(schema.replace('font-name', 'document-font-name')))


# The AI setup case (walk.ai_setup_prompt): its readers on lines built exactly as the guest's
# verifier prints a USER record (tests/way-audit/verify/wa_dump.c: the header fields, then the
# 236-byte payload, version 1, category 1, severity 0, key[64], value[160], through print_bytes).
def dump_line(seq, name, host, result, actor=1000, subject='0/0', agent=False, uid=0, euid=0, pid=2210):
    import struct  # pylint: disable=import-outside-toplevel
    payload = struct.pack('<III', 1, 1, 0) + name.encode().ljust(64, b'\0') + \
        f'actor_uid={actor} host={host} result={result}'.encode().ljust(160, b'\0')
    shown = ''.join(chr(b) if 0x20 <= b < 0x7f and b != 0x22 else '.' for b in payload)
    return (f'{seq} 12.000001 user subject={subject}{"/agent" if agent else ""} pid={pid} tid={pid} '
            f'uid={uid} euid={euid} result=0 "{shown}"')


SET_RECORDS = '\n'.join([
    dump_line(40, 'provider.key.prepare.intent', 'none', 'pending'),
    dump_line(41, 'provider.key.prepare.outcome', 'none', 'ready'),
    '42 12.100000 drop subject=0/1000 pid=77 tid=77 uid=1000 euid=1000 result=0 rights=0x3ff->0x11',
    dump_line(43, 'provider.key.set.intent', 'example.invalid', 'pending'),
    dump_line(44, 'provider.key.set.outcome', 'example.invalid', 'activated')])
EXPECTED_SET = ['prepare.intent none pending', 'prepare.outcome none ready',
                'set.intent example.invalid pending', 'set.outcome example.invalid activated']


def ai_setup_cases():
    def check(name, condition):
        if not condition:
            raise SystemExit(f'walk-checks: FAIL {name}')
        print(f'walk-checks: PASS {name}')

    def refused(call):
        try:
            call()
        except AssertionError:
            return True
        return False
    rows = walk.setup_rows(SET_RECORDS)
    check('AI setup: the dump\'s real USER line is read field by field',
          [(r['name'], r['host'], r['result'], r['actor'], r['id'], r['uid']) for r in rows][0] ==
          ('prepare.intent', 'none', 'pending', '1000', '0', '0') and len(rows) == 4)
    check('AI setup: the activated record is found', walk.setup_record(SET_RECORDS, 'provider.key.set.outcome',
                                                                      'example.invalid', 'activated', owner=1000))
    check('AI setup: another result is not it', not walk.setup_record(SET_RECORDS, 'provider.key.set.outcome',
                                                                      'example.invalid', 'activated-restart-failed'))
    check('AI setup: a longer result is not the record', not walk.setup_record(
        dump_line(9, 'provider.key.set.outcome', 'example.invalid', 'activated-restart-failed'),
        'provider.key.set.outcome', 'example.invalid', 'activated'))
    check('AI setup: a key prefix is not the record', not walk.setup_record(SET_RECORDS, 'provider.key.set',
                                                                           'example.invalid', 'activated'))
    check('AI setup: a record with actor 0 is not the owner\'s', not walk.setup_record(
        dump_line(9, 'provider.key.set.outcome', 'none', 'unchanged', actor=0), 'provider.key.set.outcome',
        'none', 'unchanged'))
    check('AI setup: another owner uid is not it', not walk.setup_record(SET_RECORDS, 'provider.key.set.outcome',
                                                                         'example.invalid', 'activated', owner=1001))
    for label, line in (('a session process as subject', dump_line(9, 'provider.key.set.outcome', 'none', 'unchanged',
                                                                   subject='0/1000', uid=1000, euid=0)),
                        ('an agent as subject', dump_line(9, 'provider.key.set.outcome', 'none', 'unchanged',
                                                          subject='12/1000', agent=True, uid=1000, euid=1000)),
                        ('a non-root writer', dump_line(9, 'provider.key.set.outcome', 'none', 'unchanged', euid=1000))):
        check(f'AI setup: {label} is not the setup service', not walk.setup_record(
            line, 'provider.key.set.outcome', 'none', 'unchanged'))
    check('AI setup: records before the start are not counted',
          not walk.setup_rows(SET_RECORDS, after=44) and len(walk.setup_rows(SET_RECORDS, after=41)) == 2)
    check('AI setup: the last sequence number of a dump', walk.audit_last_seq(SET_RECORDS) == 44)
    check('AI setup: the exact transaction passes',
          not refused(lambda: walk.setup_transaction(SET_RECORDS, 39, EXPECTED_SET, 1000)))
    check('AI setup: a missing intent fails the transaction', refused(lambda: walk.setup_transaction(
        SET_RECORDS.replace(dump_line(43, 'provider.key.set.intent', 'example.invalid', 'pending') + '\n', ''),
        39, EXPECTED_SET, 1000)))
    check('AI setup: records out of order fail it', refused(lambda: walk.setup_transaction(
        '\n'.join(SET_RECORDS.splitlines()[::-1]), 39, EXPECTED_SET, 1000)))
    check('AI setup: two writing processes fail it', refused(lambda: walk.setup_transaction(
        SET_RECORDS.replace(dump_line(44, 'provider.key.set.outcome', 'example.invalid', 'activated'),
                            dump_line(44, 'provider.key.set.outcome', 'example.invalid', 'activated', pid=2211)),
        39, EXPECTED_SET, 1000)))
    check('AI setup: a refused device request inside the transaction fails it', refused(lambda: walk.setup_transaction(
        SET_RECORDS.replace('42 12.100000 drop', '42 12.100000 refuse-device'), 39, EXPECTED_SET, 1000)))
    check('AI setup: another actor fails it', refused(lambda: walk.setup_transaction(SET_RECORDS, 39, EXPECTED_SET, 0)))
    wrong = ('pam_unix(polkit-1:auth): authentication failure; logname=wayuser uid=1000 euid=0 tty= '
             'ruser=wayuser rhost=  user=wayuser')
    check('AI setup: the wrong password line', bool(walk.POLKIT_AUTH_FAILED.search(wrong)))
    check('AI setup: another user\'s failure is not it',
          not walk.POLKIT_AUTH_FAILED.search(wrong.replace('user=wayuser', 'user=waysecond')))
    # The key folders are listed by tools/readback.py, here on a made-up root filesystem.
    folder = Path(tempfile.mkdtemp(prefix='walk-checks-', dir=ROOT / 'local/tmp'))
    try:
        (folder / 'root/etc/wayllm/keys').mkdir(parents=True)
        (folder / 'root/etc/wayllm/providers.d').mkdir(parents=True)
        (folder / 'root/etc/wayllm/keys/k-1a2b').write_bytes(b'key')
        with open(folder / 'root.img', 'wb') as stream:
            stream.truncate(8 * 1024 * 1024)
        # The tool root's mkfs.ext4 with the tree's pinned configuration (tools/toolroot-bin/mke2fs),
        # by path: never the machine's program or its /etc/mke2fs.conf.
        subprocess.run([str(ROOT / 'tools/toolroot-bin/mkfs.ext4'), '-q', '-F', '-d', str(folder / 'root'),
                        str(folder / 'root.img')], check=True, capture_output=True)
        with walk.readback.Reader(folder / 'root.img', 0, walk.IMAGE_READ) as image:
            check('AI setup: an empty folder lists no name', image.listing('/etc/wayllm/providers.d') == [])
            check('AI setup: a key file is listed', image.listing('/etc/wayllm/keys') == ['k-1a2b'])
            check('AI setup: a folder is told from a file and from nothing',
                  (image.kind('/etc/wayllm/keys'), image.kind('/etc/wayllm/keys/k-1a2b'), image.kind('/etc/no'))
                  == ('folder', 'file', None))
    finally:
        shutil.rmtree(folder)
    # The walk's structure: the case runs in the first boot before its power-off, and the key
    # folder is read from the disk after that boot and before the returning one.
    import ast  # pylint: disable=import-outside-toplevel
    import inspect  # pylint: disable=import-outside-toplevel
    # The first boot's walk is read from the file, by name: tests/way-image/probe_contract_test.py
    # refuses any reference to it that is not a call (no alias may dodge the kiosk probe).
    walk_source = (ROOT / 'tests/way-image/walk.py').read_text()
    first_boot = next(ast.get_source_segment(walk_source, node) for node in ast.parse(walk_source).body
                   if isinstance(node, ast.FunctionDef) and node.name == 'on' + '_walk')
    check('AI setup: the first boot runs it before its power-off',
          0 < first_boot.find('ai_setup_prompt(boot, password)') < first_boot.find('boot.desktop_poweroff()'))
    main = inspect.getsource(walk.main)
    check('AI setup: the disk is read between the first and the returning boot',
          main.find('on_walk(boot, password, probe)') < main.find('ai_configuration_on_disk(disk, run, ')
          < main.find('returning_walk(boot, password)'))
    check('AI setup: a recorded failure fails the walk before its PASS verdict',
          0 < main.find('if AI_SETUP_FAILURES:') < main.find("'verdict': 'PASS'"))
    secureboot = (ROOT / 'tests/way-secureboot/walk.py').read_text()
    check('AI setup: the Secure Boot walk fails on a recorded failure before its PASS verdict',
          0 < secureboot.find('if walk.AI_SETUP_FAILURES:') < secureboot.find("result = {'verdict': 'PASS'"))
    whole = inspect.getsource(walk.ai_setup_prompt)
    check('AI setup: the refusals run whatever the active part did',
          whole.find('ai_setup_active(boot, password)') < whole.find('ai_setup_refusals(boot)')
          and 'raise AssertionError' in whole)
    case = inspect.getsource(walk.ai_setup_active)
    check('AI setup: a wrong password comes before the owner\'s, in the first request',
          'wrong_first=True' in case and case.find("'way-ai-setup set\\n'") < case.find('wrong_first=True'))
    check('AI setup: set, then the cancelled replacement, then removal',
          0 < case.find("'way-ai-setup set\\n'") < case.find("'way-ai-setup replace\\n'") <
          case.find("keys('ctrl', 'c')") < case.find("'way-ai-setup remove\\n'"))
    check('AI setup: each request is checked as one exact transaction', case.count('setup_transaction(') == 3)
    check('AI setup: the disk scan gets the throwaway key',
          'ai_configuration_on_disk(disk, run, AI_SETUP_KEY[0]' in main)


# The steps install_flush_at_stop made before WL_WALK_SHUTDOWN_STATUS existed, as recorded with it
# off: <disk> the private disk, <work> its stage, <root> the checkout, <volume> the root volume.
FLUSH_UNIT = '/etc/systemd/system/way-image-flush-at-stop.service'
FLUSH_STEPS = (
    ['qemu-img convert -O raw -S 4k <disk> <work>/disk.raw']
    + [f'debugfs -w -R {command} <volume>' for command in (
        'mkdir /usr/lib/way-image-test', 'mkdir /var/lib/way-image-test',
        'write <root>/tests/way-image/flush-at-stop.sh /usr/lib/way-image-test/flush-at-stop.sh',
        f'write <root>/tests/way-image/flush-at-stop.service {FLUSH_UNIT}',
        'write <work>/flush-token /var/lib/way-image-test/flush-token',
        f'symlink /etc/systemd/system/multi-user.target.wants/way-image-flush-at-stop.service {FLUSH_UNIT}')]
    + [f'debugfs -w -R sif {path} {field} <volume>'
       for path, mode in (('/usr/lib/way-image-test', '040755'), ('/var/lib/way-image-test', '040700'),
                          ('/usr/lib/way-image-test/flush-at-stop.sh', '0100755'), (FLUSH_UNIT, '0100644'),
                          ('/var/lib/way-image-test/flush-token', '0100600'))
       for field in ('uid 0', 'gid 0', f'mode {mode}')]
    + [f'debugfs -R stat {path} <volume>' for path in (
        '/usr/lib/way-image-test/flush-at-stop.sh', FLUSH_UNIT,
        '/etc/systemd/system/multi-user.target.wants/way-image-flush-at-stop.service',
        '/var/lib/way-image-test/flush-token')]
    + ['qemu-img convert -O qcow2 -S 4k <work>/disk.raw <work>/disk.qcow2'])
def dropin_steps(source, folder, target, made):
    """The steps of one drop-in (walk.install_dropin): its folder looked up, made when `made`,
    the file written root-owned 0644, both read back."""
    return ([f'debugfs -R stat {folder} <volume>']
            + ([f'debugfs -w -R mkdir {folder} <volume>']
               + [f'debugfs -w -R sif {folder} {field} <volume>' for field in ('uid 0', 'gid 0', 'mode 040755')]
               if made else [])
            + [f'debugfs -w -R write <root>/tests/way-image/{source} {target} <volume>']
            + [f'debugfs -w -R sif {target} {field} <volume>' for field in ('uid 0', 'gid 0', 'mode 0100644')]
            + [f'debugfs -R stat {folder} <volume>', f'debugfs -R stat {target} <volume>',
               f'debugfs -R cat {target} <volume>'])


DROPIN = '/etc/systemd/system.conf.d/way-walk-shutdown-status.conf'
PROBE = '/etc/sysctl.d/zz-way-walk-hang-probe.conf'


def status_steps(made):
    return dropin_steps('shutdown-status.conf', '/etc/systemd/system.conf.d', DROPIN, made)


def probe_steps(made):
    return dropin_steps('hang-probe.conf', '/etc/sysctl.d', PROBE, made)
# What systemd shows with the drop-in (StatusUnitFormat=combined), as written to the console.
brand_values = walk.screens.brand.conf()
BRAND_VERSION = f"{brand_values['NAME']} {brand_values['VERSION_ID']}"
STATUS_LINES = (f'\x1b[0;1;37mWelcome to \x1b[0m\x1b[1m{BRAND_VERSION}\x1b[0m!\r\n'
                '[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39mway-w1-harmless.service\x1b[0m - Harmless unit.\r\n'
                '[\x1b[0;32m  OK  \x1b[0m] Started serial-getty@ttyS0.service - Serial Getty on ttyS0.\r\n'
                '         Stopping way-image-flush-at-stop.service - Test-only flush of the kernel log\'s rate '
                'limiter at shutdown...\r\n'
                '[\x1b[0;1;31mFAILED\x1b[0m] Failed to stop way-x.service - X.\r\n'
                '\r\x1b[K[\x1b[0;31m*     \x1b[0m] A stop job is running for way-x.service - X (12s / 1min 30s)\r\n'
                '[\x1b[0;32m  OK  \x1b[0m] Reached target poweroff.target - System Power Off.\r\n')


def private_disk(folder, tree):
    """A private installed disk as install_flush_at_stop reads one (reproducible.partitions): GPT
    with an EFI, a boot and a root partition, the root an ext4 of the folder `tree`, made with
    the tool root's mkfs.ext4 by path (as above) and the tool root's sfdisk and qemu-img."""
    layout = sys.modules['reproducible']
    raw = folder / 'disk.raw'
    with open(raw, 'wb') as stream:
        stream.truncate((6144 + 16384 + 2048) * 512)
    table = ''.join(f'start={start}, size={size}, type={str(kind).upper()}\n' for start, size, kind in (
        (2048, 2048, layout.ESP_TYPE), (4096, 2048, layout.BOOT_TYPE), (6144, 16384, layout.ROOT_TYPE)))
    subprocess.run(['sfdisk', '-q', str(raw)], input='label: gpt\n' + table, text=True, check=True, capture_output=True)
    root = folder / 'root.img'
    with open(root, 'wb') as stream:
        stream.truncate(16384 * 512)
    subprocess.run([str(ROOT / 'tools/toolroot-bin/mkfs.ext4'), '-q', '-F', '-d', str(tree), str(root)],
                   check=True, capture_output=True)
    with open(raw, 'r+b') as stream:
        stream.seek(2048 * 512)
        stream.write(os.urandom(2 * 2048 * 512))
        stream.seek(6144 * 512)
        stream.write(root.read_bytes())
    disk = folder / 'installed.qcow2'
    subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', str(raw), str(disk)], check=True)
    raw.unlink()
    root.unlink()
    return disk


SWITCHES = ('WL_WALK_SHUTDOWN_STATUS', 'WL_WALK_HANG_PROBE')


@contextlib.contextmanager
def switches(status=None, probe=None):
    """WL_WALK_SHUTDOWN_STATUS and WL_WALK_HANG_PROBE as given (None: unset), put back after."""
    saved = {name: os.environ.pop(name, None) for name in SWITCHES}
    try:
        for name, value in zip(SWITCHES, (status, probe)):
            if value is not None:
                os.environ[name] = value
        yield
    finally:
        for name, value in saved.items():
            os.environ.pop(name, None)
            if value is not None:
                os.environ[name] = value


def flush_steps(disk, environment, probe=None):
    """Run the walk's install_flush_at_stop on `disk` with WL_WALK_SHUTDOWN_STATUS as given and
    WL_WALK_HANG_PROBE as `probe` (None: unset); every program it ran, named as in FLUSH_STEPS."""
    from unittest import mock  # pylint: disable=import-outside-toplevel
    real = subprocess.run
    steps = []
    work = f'{disk}.flush-stage'
    def spy(argv, *args, **kwargs):
        line = ' '.join(['debugfs' if str(argv[0]).endswith('/debugfs') else str(argv[0])] + [str(a) for a in argv[1:]])
        line = line.replace(work, '<work>').replace(str(disk), '<disk>').replace(str(ROOT), '<root>')
        steps.append(re.sub(r' <work>/disk\.raw\?offset=\d+$', ' <volume>', line))
        return real(argv, *args, **kwargs)
    with switches(environment, probe), mock.patch.object(walk.subprocess, 'run', side_effect=spy):
        walk.install_flush_at_stop(disk)
    return steps


def disk_files(disk, folder, *paths):
    """{path: (stat text, bytes or None)} read from the disk's root volume with the tool root's
    debugfs, and the digest of its EFI and boot partitions."""
    import hashlib  # pylint: disable=import-outside-toplevel
    raw = folder / 'read.raw'
    subprocess.run(['qemu-img', 'convert', '-O', 'raw', str(disk), str(raw)], check=True)
    volume = f'{raw}?offset={6144 * 512}'
    found = {}
    for path in paths:
        stat = subprocess.run(['debugfs', '-R', f'stat {path}', volume], capture_output=True, text=True, check=True).stdout
        data = (subprocess.run(['debugfs', '-R', f'cat {path}', volume], capture_output=True, check=True).stdout
                if 'Type: regular' in stat else None)
        found[path] = (stat, data)
    with open(raw, 'rb') as stream:
        stream.seek(2048 * 512)
        protected = hashlib.sha256(stream.read(2 * 2048 * 512)).hexdigest()
    raw.unlink()
    return found, protected


def shutdown_status_cases():
    """The diagnostic switch WL_WALK_SHUTDOWN_STATUS (walk.py's head)."""
    import ast  # pylint: disable=import-outside-toplevel
    def check(name, condition, detail=''):
        if not condition:
            raise SystemExit(f'walk-checks: FAIL {name} {detail}'.rstrip())
        print(f'walk-checks: PASS {name}')
    source = walk.SHUTDOWN_STATUS_SOURCE.read_bytes()
    check('shutdown status: the drop-in shows status by unit name and leaves the log target to the journal',
          b'\n[Manager]\nShowStatus=yes\nStatusUnitFormat=combined\nLogLevel=info\nLogTarget=journal-or-kmsg\n' in source
          and source.endswith(b'LogTarget=journal-or-kmsg\n') and walk.SHUTDOWN_STATUS_DROPIN == DROPIN)
    folder = Path(tempfile.mkdtemp(prefix='walk-status-', dir=ROOT / 'local/tmp'))
    try:
        bare = folder / 'tree'
        (bare / 'etc/systemd/system/multi-user.target.wants').mkdir(parents=True)
        (bare / 'usr/lib').mkdir(parents=True)
        (bare / 'var/lib').mkdir(parents=True)
        held = folder / 'tree-held'
        shutil.copytree(bare, held, symlinks=True)
        (held / 'etc/systemd/system.conf.d').mkdir()
        (held / 'etc/systemd/system.conf.d/other.conf').write_text('[Manager]\n')
        for name, environment in (('unset', None), ('empty', ''), ('0', '0')):
            run = folder / f'off-{name}'
            run.mkdir()
            disk = private_disk(run, bare)
            steps = flush_steps(disk, environment)
            check(f'shutdown status off ({name}): exactly the steps of the walk before the switch',
                  steps == FLUSH_STEPS, '\n'.join(steps))
            files, _ = disk_files(disk, run, FLUSH_UNIT, '/etc/systemd/system.conf.d', DROPIN)
            check(f'shutdown status off ({name}): the flush unit is there, the drop-in and its folder are not',
                  'Type: regular' in files[FLUSH_UNIT][0] and 'Inode:' not in files[DROPIN][0]
                  and 'Inode:' not in files['/etc/systemd/system.conf.d'][0])
        for name, tree, extra in (('no folder', bare, True), ('folder there', held, False)):
            run = folder / ('on-' + name.replace(' ', '-'))
            run.mkdir()
            disk = private_disk(run, tree)
            _, before = disk_files(disk, run)
            steps = flush_steps(disk, '1')
            wanted = FLUSH_STEPS[:-1] + status_steps(extra) + FLUSH_STEPS[-1:]
            check(f'shutdown status on ({name}): the steps of the walk before the switch, then the drop-in\'s alone',
                  steps == wanted, '\n'.join(steps))
            files, after = disk_files(disk, run, FLUSH_UNIT, '/etc/systemd/system.conf.d', DROPIN,
                                      '/etc/systemd/system.conf.d/other.conf')
            stat, data = files[DROPIN]
            check(f'shutdown status on ({name}): the drop-in is on the disk, root-owned, 0644, the source\'s bytes',
                  data == source and 'User:     0' in stat and 'Group:     0' in stat and 'Mode:  0644' in stat, stat[:300])
            folder_stat = files['/etc/systemd/system.conf.d'][0]
            check(f'shutdown status on ({name}): its folder is a directory, made root-owned 0755 only when there was none',
                  'Type: directory' in folder_stat and (('User:     0' in folder_stat and 'Mode:  0755' in folder_stat)
                                                        if extra else 'User:     0' not in folder_stat), folder_stat[:300])
            check(f'shutdown status on ({name}): the flush unit is there too, the EFI and boot partitions are unchanged',
                  'Type: regular' in files[FLUSH_UNIT][0] and before == after)
            if not extra:
                check('shutdown status on (folder there): a drop-in already there is left as it was',
                      files['/etc/systemd/system.conf.d/other.conf'][1] == b'[Manager]\n')
        run = folder / 'refused'
        run.mkdir()
        disk = private_disk(run, bare)
        image = disk.read_bytes()
        for value in ('yes', 'true', ' 1', '2'):
            try:
                steps = flush_steps(disk, value)
                refused = False
            except SystemExit as error:
                steps, refused = [], 'WL_WALK_SHUTDOWN_STATUS' in str(error)
            check(f'shutdown status {value!r}: refused before the disk is touched',
                  refused and not steps and disk.read_bytes() == image
                  and not Path(f'{disk}.flush-stage').exists() and not Path(f'{disk}.flush-token').exists())
        # A power-off that did not end: the same failure line, switch on or off; on, the console's
        # last lines are printed as well.
        import io  # pylint: disable=import-outside-toplevel
        class Ended:
            POWEROFF_WAIT = walk.Boot.POWEROFF_WAIT
        boot = Ended()
        boot.log = run / 'serial.log'
        boot.log.write_bytes(b'before the power-off\n' + STATUS_LINES.encode())
        boot.run = run / 'disabled'
        said = {}
        for value in ('0', '1'):
            printed = io.StringIO()
            try:
                with switches(value), contextlib.redirect_stdout(printed):
                    walk.Boot.power_pending(boot, len('before the power-off\n'), 'the guest did not power itself off')
            except AssertionError as error:
                said[value] = (str(error), printed.getvalue())
        check('shutdown status: a power-off that did not end fails with the same line, switch on or off',
              set(said) == {'0', '1'} and said['0'][0] == said['1'][0] and said['0'][0].startswith(
                  f'the guest did not power itself off within {walk.Boot.POWEROFF_WAIT} s'), str(said))
        check('shutdown status: on, the console\'s last lines are printed, by the boot; off, nothing',
              said['0'][1] == '' and 'disabled: shutdown status: [ OK ] Reached target poweroff.target' not in said['1'][1]
              and 'disabled: shutdown status: [  OK  ] Reached target poweroff.target - System Power Off.' in said['1'][1]
              and 'disabled: shutdown status: [*     ] A stop job is running for way-x.service' in said['1'][1]
              and 'before the power-off' not in said['1'][1], said['1'][1] if said else '')
        # Status lines on a console: no failure marker, no kernel line, no fault of the brand check.
        console = run / 'console.log'
        console.write_bytes(STATUS_LINES.encode())
        judged = subprocess.run(['sh', str(ROOT / 'tools/judge-log.sh'), '--console', str(console)],
                                capture_output=True, text=True)
        check('shutdown status: the console judge finds no marker in systemd\'s status lines',
              judged.returncode == 0, judged.stdout + judged.stderr)
        sample = f'{BRAND_VERSION} waylinux ttyS0\n\nwaylinux login: '
        check('shutdown status: status lines add no fault to the serial brand check',
              walk.serial_brand_faults(STATUS_LINES + sample) == walk.serial_brand_faults(sample))
    finally:
        shutil.rmtree(folder)
    # No image build sees the drop-in: no tracked file outside tests/ and docs/ names it or the
    # switch, and within tests/ only the walks and this test do. The walk writes it in one place,
    # behind the switch, inside the private disk's installer.
    names = ('shutdown-status.conf', 'WL_WALK_SHUTDOWN_STATUS', 'way-walk-shutdown-status', 'SHUTDOWN_STATUS_',
             'hang-probe.conf', 'WL_WALK_HANG_PROBE', 'way-walk-hang-probe', 'HANG_PROBE_')
    listed = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], capture_output=True, check=True).stdout
    naming = sorted(name for name in listed.decode().split('\0') if name and (ROOT / name).is_file()
                    and any(word.encode() in (ROOT / name).read_bytes() for word in names))
    allowed = {'tests/way-image/walk.py', 'tests/way-image/walk_checks_test.py', 'tests/way-image/shutdown-status.conf',
               'tests/way-image/hang-probe.conf', 'tests/way-secureboot/walk.py'}
    check('shutdown status and hang probe: no file outside tests/ and docs/ names a drop-in or a switch',
          all(name.startswith('docs/') or name in allowed for name in naming) and set(naming) >= allowed - {
              'tests/way-image/shutdown-status.conf', 'tests/way-image/hang-probe.conf'}, str(naming))
    tree = ast.parse((ROOT / 'tests/way-image/walk.py').read_text())
    calls = [(function.name, node) for function in ast.walk(tree) if isinstance(function, ast.FunctionDef)
             for node in ast.walk(function) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name) and node.func.id == 'install_dropin']
    installer = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'install_flush_at_stop')
    guarded = sorted((node.test.id, ast.unparse(node.body[0].value.args[2]))
                     for node in ast.walk(installer) if isinstance(node, ast.If) and isinstance(node.test, ast.Name)
                     and len(node.body) == 1 and isinstance(node.body[0], ast.Expr)
                     and isinstance(node.body[0].value, ast.Call) and getattr(node.body[0].value.func, 'id', '') == 'install_dropin')
    check('shutdown status and hang probe: each drop-in is written only from the private disk\'s installer, behind its switch',
          [name for name, _ in calls] == ['install_flush_at_stop'] * 2
          and guarded == [('probe', 'HANG_PROBE_SOURCE'), ('status', 'SHUTDOWN_STATUS_SOURCE')], str(calls) + str(guarded))
    source = (ROOT / 'tests/way-image/walk.py').read_text()
    installer_text = ast.get_source_segment(source, installer)
    check('shutdown status and hang probe: the installer reads both switches before it makes anything',
          0 < installer_text.find('status, probe = shutdown_status_on(), hang_probe_on()') < installer_text.find('work.mkdir()'))



class Guest:
    """A stand-in guest for a power-off: its QEMU ends at once (`ends`) or never; QMP notes each
    key chord, the console answers each with a line, and a QMP that `fails` refuses every key."""
    def __init__(self, log, ends, fails=False):
        self.log, self.ends, self.fails, self.sent = log, ends, fails, []

    def wait(self, timeout=None):
        if self.ends:
            return 0
        raise subprocess.TimeoutExpired('qemu-system-x86_64', timeout)

    def poll(self):
        return 0 if self.ends else None

    def keys(self, *keys, hold=20):
        if self.fails:
            raise OSError('QMP closed')
        self.sent.append(keys)
        with self.log.open('ab') as stream:
            stream.write(f'[   99.000000] sysrq: key {keys[-1]}\n'.encode())


class Ending(walk.Boot):
    """walk.Boot's own poweroff() and power_pending() on a stand-in guest (Guest): nothing else."""
    HANG_PROBE_QUIET = .2
    HANG_PROBE_LIMIT = 1

    def __init__(self, run, ends, fails=False):
        self.run = run
        run.mkdir()
        self.log = run / 'serial.log'
        self.log.write_bytes(b'wayuser@waylinux:~$ ')
        self.process = self.qmp = Guest(self.log, ends, fails)
        self.judged = False

    def flush_limiter(self):
        pass

    def send(self, line):
        with self.log.open('ab') as stream:
            stream.write(line.encode() + b'\n')

    def shot(self, name):
        pass

    def shutdown_log(self, start):
        self.judged = True


def hang_probe_cases():
    """The hang probe switch WL_WALK_HANG_PROBE (walk.py's head)."""
    import ast  # pylint: disable=import-outside-toplevel
    import io  # pylint: disable=import-outside-toplevel
    from unittest import mock  # pylint: disable=import-outside-toplevel
    def check(name, condition, detail=''):
        if not condition:
            raise SystemExit(f'walk-checks: FAIL {name} {detail}'.rstrip())
        print(f'walk-checks: PASS {name}')
    source = walk.HANG_PROBE_SOURCE.read_bytes()
    check('hang probe: the drop-in sets kernel.sysrq to 10 (0x2 log level, 0x8 dumps), and nothing else',
          [line for line in source.decode().splitlines() if line.strip() and not line.startswith('#')]
          == ['kernel.sysrq = 10'] and walk.HANG_PROBE_DROPIN == PROBE)
    status = walk.SHUTDOWN_STATUS_SOURCE.read_bytes()
    folder = Path(tempfile.mkdtemp(prefix='walk-probe-', dir=ROOT / 'local/tmp'))
    try:
        bare = folder / 'tree'
        (bare / 'etc/systemd/system/multi-user.target.wants').mkdir(parents=True)
        (bare / 'usr/lib').mkdir(parents=True)
        (bare / 'var/lib').mkdir(parents=True)
        held = folder / 'tree-held'
        shutil.copytree(bare, held, symlinks=True)
        (held / 'etc/systemd/system.conf.d').mkdir()
        (held / 'etc/sysctl.d').mkdir()
        (held / 'etc/sysctl.d/10-other.conf').write_text('vm.swappiness = 60\n')
        for name, value in (('empty', ''), ('0', '0')):
            run = folder / f'off-{name}'
            run.mkdir()
            disk = private_disk(run, bare)
            steps = flush_steps(disk, None, value)
            files, _ = disk_files(disk, run, PROBE, '/etc/sysctl.d')
            check(f'hang probe off ({name}): exactly the steps of the walk before the switches, no drop-in, no folder',
                  steps == FLUSH_STEPS and 'Inode:' not in files[PROBE][0] and 'Inode:' not in files['/etc/sysctl.d'][0],
                  '\n'.join(steps))
        for name, tree, status_value, made in (('alone, no folder', bare, None, True),
                                               ('with the shutdown status, folders there', held, '1', False)):
            run = folder / ('on-' + name.replace(' ', '-').replace(',', ''))
            run.mkdir()
            disk = private_disk(run, tree)
            _, before = disk_files(disk, run)
            steps = flush_steps(disk, status_value, '1')
            wanted = FLUSH_STEPS[:-1] + (status_steps(False) if status_value else []) + probe_steps(made) + FLUSH_STEPS[-1:]
            check(f'hang probe on ({name}): the steps of the walk before the switches, then only the drop-ins\'',
                  steps == wanted, '\n'.join(steps))
            files, after = disk_files(disk, run, FLUSH_UNIT, '/etc/sysctl.d', PROBE, DROPIN, '/etc/sysctl.d/10-other.conf')
            stat, data = files[PROBE]
            check(f'hang probe on ({name}): the drop-in is on the disk, root-owned, 0644, the source\'s bytes',
                  data == source and 'User:     0' in stat and 'Group:     0' in stat and 'Mode:  0644' in stat, stat[:300])
            made_stat = files['/etc/sysctl.d'][0]
            check(f'hang probe on ({name}): its folder is a directory, made root-owned 0755 only when there was none',
                  'Type: directory' in made_stat and (('User:     0' in made_stat and 'Mode:  0755' in made_stat)
                                                      if made else 'User:     0' not in made_stat), made_stat[:300])
            check(f'hang probe on ({name}): the flush unit is there, the EFI and boot partitions are unchanged',
                  'Type: regular' in files[FLUSH_UNIT][0] and before == after)
            if status_value:
                check('hang probe with the shutdown status: both drop-ins, and a sysctl file already there is left as it was',
                      files[DROPIN][1] == status and files['/etc/sysctl.d/10-other.conf'][1] == b'vm.swappiness = 60\n')
            else:
                check('hang probe alone: no shutdown status drop-in', 'Inode:' not in files[DROPIN][0])
        run = folder / 'refused'
        run.mkdir()
        disk = private_disk(run, bare)
        image = disk.read_bytes()
        for value in ('yes', 'on', '1 ', '-1'):
            try:
                steps, refused = flush_steps(disk, None, value), False
            except SystemExit as error:
                steps, refused = [], 'WL_WALK_HANG_PROBE' in str(error)
            check(f'hang probe {value!r}: refused before the disk is touched',
                  refused and not steps and disk.read_bytes() == image
                  and not Path(f'{disk}.flush-stage').exists() and not Path(f'{disk}.flush-token').exists())
        # install() reads both switches before it makes the target (the review's note).
        for status_value, probe_value, name in (('yes', None, 'WL_WALK_SHUTDOWN_STATUS'), (None, 'yes', 'WL_WALK_HANG_PROBE')):
            target = run / 'target.qcow2'
            ran = []
            def ran_one(*args, **_kwargs):
                ran.append(args)
                raise RuntimeError('install() ran a step before refusing the switch')
            try:
                with switches(status_value, probe_value), \
                        mock.patch.object(walk.subprocess, 'run', side_effect=ran_one), \
                        mock.patch.object(walk.subprocess, 'check_output', side_effect=ran_one), \
                        mock.patch.object(walk, 'guest_ui_font', side_effect=ran_one):
                    walk.install(run / 'no-medium.qcow2', target)
                refused = False
            except RuntimeError:
                refused = False
            except SystemExit as error:
                refused = name in str(error)
            check(f'install(): a bad {name} is refused before anything runs or the target is made',
                  refused and not ran and not target.exists())
        # The probe runs on a power-off that did not end, with the switch on, only.
        said = {}
        for probe_value in (None, '0', '1'):
            for ends in (False, True):
                boot = Ending(folder / f'boot-{probe_value}-{ends}', ends)
                printed = io.StringIO()
                error = None
                with switches(None, probe_value), contextlib.redirect_stdout(printed):
                    try:
                        boot.poweroff()
                    except AssertionError as failure:
                        error = str(failure)
                said[probe_value, ends] = (error, boot.qmp.sent, printed.getvalue(), boot)
        chords = [('alt', 'sysrq', key) for key in ('8', 'w', 'l', 't')]
        error, sent, printed, boot = said['1', False]
        kept = boot.run / 'hang-probe.log'
        check('hang probe on, a power-off that did not end: Alt+SysRq 8, w, l, t, in that order',
              sent == chords, str(sent))
        check('hang probe on, a power-off that did not end: the console from the request on is kept, dumps included',
              kept.exists() and kept.read_bytes().startswith(b'systemctl poweroff\n')
              and kept.read_bytes().endswith(b'sysrq: key t\n') and f'hang probe: SysRq 8 w l t sent' in printed
              and boot.log.read_bytes().startswith(b'wayuser@waylinux:~$ '))
        check('hang probe: a power-off that did not end fails with the same line, switch on, off or unset',
              error is not None and error == said['0', False][0] == said[None, False][0]
              and error.startswith(f'the guest did not power itself off within {walk.Boot.POWEROFF_WAIT} s'), str(said))
        check('hang probe off or unset, a power-off that did not end: no key, nothing kept, nothing printed',
              all(said[value, False][1] == [] and not (said[value, False][3].run / 'hang-probe.log').exists()
                  and 'hang probe' not in said[value, False][2] for value in (None, '0')))
        check('hang probe on or off, a power-off that ended: no key, nothing kept, the shutdown judged',
              all(said[value, True][0] is None and said[value, True][1] == [] and said[value, True][3].judged
                  and not (said[value, True][3].run / 'hang-probe.log').exists() for value in (None, '0', '1')))
        boot = Ending(folder / 'boot-qmp-gone', False, fails=True)
        printed = io.StringIO()
        with switches(None, '1'), contextlib.redirect_stdout(printed):
            try:
                boot.poweroff()
                error = None
            except AssertionError as failure:
                error = str(failure)
        check('hang probe: a key QMP refuses ends the probe; the failure line is the same and the console kept',
              error == said['0', False][0] and 'SysRq 8 not sent' in printed.getvalue()
              and 'SysRq none sent' in printed.getvalue() and (boot.run / 'hang-probe.log').exists())
    finally:
        shutil.rmtree(folder)
    # Where the walk probes: hang_probe() only from power_pending(), behind the switch, after the
    # failure line's detail is taken; power_pending() only where a power-off's wait ran out.
    text = (ROOT / 'tests/way-image/walk.py').read_text()
    tree = ast.parse(text)
    boot_class = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Boot')
    methods = {node.name: node for node in boot_class.body if isinstance(node, ast.FunctionDef)}
    def called(node, name):
        return [call for call in ast.walk(node) if isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute) and call.func.attr == name]
    probing = sorted(name for name, node in methods.items() if called(node, 'hang_probe'))
    pending = ast.get_source_segment(text, methods['power_pending'])
    check('hang probe: only power_pending() probes, behind the switch, after the failure line\'s detail',
          probing == ['power_pending'] and 0 < pending.find('detail = flush_unit_detail(')
          < pending.find('if hang_probe_on():\n            # After') < pending.find('self.hang_probe(start)')
          < pending.find('raise AssertionError'), str(probing))
    handlers = [handler for node in methods.values() for handler in ast.walk(node)
                if isinstance(handler, ast.ExceptHandler) and called(handler, 'power_pending')]
    callers = sorted(name for name, node in methods.items() if called(node, 'power_pending'))
    check('hang probe: power_pending() is called only where a power-off\'s wait ran out (poweroff, desktop_poweroff)',
          callers == ['desktop_poweroff', 'poweroff'] and len(handlers) == 2
          and all(ast.unparse(handler.type) == 'subprocess.TimeoutExpired' for handler in handlers)
          and sum(len(called(node, 'power_pending')) for node in methods.values()) == 2, str(callers))
    check('hang probe: the walk still waits POWEROFF_WAIT (60 s) for a power-off', walk.Boot.POWEROFF_WAIT == 60)
    install = ast.get_source_segment(text, next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                                                and node.name == 'install'))
    check('install(): both switches are read before the font, the target and image/install.py',
          0 < install.find('shutdown_status_on()') < install.find('hang_probe_on()') < install.find('UI_FONTS')
          < install.find("'qemu-img', 'create'") < install.find('image/install.py'))

if __name__ == '__main__':
    main()
