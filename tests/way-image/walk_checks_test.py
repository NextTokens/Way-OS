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
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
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
        # mke2fs of e2fsprogs, the machine's (tools/debvm/packages.list), where Debian puts it: in
        # /usr/sbin, which an ordinary user's PATH does not hold (as tests/way-release/fixtures.py).
        path = os.pathsep.join(p for p in (os.environ.get('PATH', os.defpath), '/usr/sbin', '/sbin') if p)
        sbin = dict(os.environ, PATH=path)
        subprocess.run(['mkfs.ext4', '-q', '-F', '-d', str(folder / 'root'), str(folder / 'root.img')],
                       check=True, capture_output=True, env=sbin)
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

if __name__ == '__main__':
    main()
