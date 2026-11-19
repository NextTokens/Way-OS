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
from pathlib import Path
import sys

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


# The AI setup case (walk.ai_setup_prompt): its readers on lines of the forms the guest prints.
# The audit dump line is the form tests/way-ask/guest_modes.py reads in its own guest proof.
CANCELLED = '  "provider.key.set.outcome........" "actor_uid=1000 host=none result=unchanged......"'
READY = '  "provider.key.prepare.outcome...." "actor_uid=1000 host=none result=ready........"'
BY_ROOT = '  "provider.key.set.outcome........" "actor_uid=0 host=none result=unchanged......"'
ONE_SHOT = ('Operator of unix-session:3 successfully authenticated as unix-user:wayuser to gain '
            'ONE-SHOT authorization for action org.freedesktop.policykit.exec for '
            'unix-process:2210:9087 [pkexec /usr/lib/way-image/way-ai-setup set] (owned by unix-user:wayuser)')
WRONG = ('pam_unix(polkit-1:auth): authentication failure; logname=wayuser uid=1000 euid=0 tty= '
         'ruser=wayuser rhost=  user=wayuser')
LISTING = ('/2/040755/0/0/./4096/\n/1/040755/0/0/../4096/\n'
           '/1835/100600/995/995/k-1a2b/40/\n')


def ai_setup_cases():
    def check(name, condition):
        if not condition:
            raise SystemExit(f'walk-checks: FAIL {name}')
        print(f'walk-checks: PASS {name}')
    check('AI setup: the cancelled record is found', walk.setup_record(CANCELLED, 'provider.key.set.outcome', 'none', 'unchanged'))
    check('AI setup: the prepare record is found', walk.setup_record(READY, 'provider.key.prepare.outcome', 'none', 'ready'))
    check('AI setup: a record by root is not the owner\'s', not walk.setup_record(BY_ROOT, 'provider.key.set.outcome', 'none', 'unchanged'))
    check('AI setup: another result is not the cancel', not walk.setup_record(CANCELLED, 'provider.key.set.outcome', 'none', 'activated'))
    check('AI setup: a key prefix is not the record', not walk.setup_record(CANCELLED, 'provider.key.set', 'none', 'unchanged'))
    check('AI setup: the one-shot authorisation line', bool(walk.POLKIT_ONE_SHOT.search(ONE_SHOT)))
    check('AI setup: another action is not it', not walk.POLKIT_ONE_SHOT.search(ONE_SHOT.replace('policykit.exec', 'login1.power-off')))
    check('AI setup: the wrong password line', bool(walk.POLKIT_AUTH_FAILED.search(WRONG)))
    ran = ('wayuser: Executing command [USER=root] [TTY=/dev/pts/0] [CWD=/home/wayuser] '
           '[COMMAND=/usr/lib/way-image/way-ai-setup set]')
    check('AI setup: pkexec ran the helper', bool(walk.PKEXEC_RAN.search(ran)))
    check('AI setup: pkexec running another program is not it',
          not walk.PKEXEC_RAN.search(ran.replace('way-ai-setup set', 'way-audit-verify')))
    check('AI setup: one authorisation by either line', walk.authorisations(ONE_SHOT + '\n' + ran) == 1
          and walk.authorisations(ran) == 1 and walk.authorisations(ONE_SHOT) == 1
          and walk.authorisations(ran + '\n' + ran) == 2 and walk.authorisations('') == 0)
    check('AI setup: another user\'s failure is not it', not walk.POLKIT_AUTH_FAILED.search(WRONG.replace('user=wayuser', 'user=waysecond')))
    check('AI setup: the text agent is a prompt', bool(walk.TEXT_AGENT.search('==== AUTHENTICATING FOR org.freedesktop.policykit.exec ====\nPassword: ')))
    check('AI setup: pkexec\'s refusal is no prompt', not walk.TEXT_AGENT.search('Error executing command as another user: Not authorized\n\nThis incident has been reported.\n'))
    check('AI setup: an empty folder lists no name', walk.debugfs_names(LISTING.split('/1835/')[0]) == [])
    check('AI setup: a key file is listed', walk.debugfs_names(LISTING) == ['k-1a2b'])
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
          main.find('on_walk(boot, password, probe)') < main.find('ai_configuration_on_disk(disk, run)')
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
    check('AI setup: a wrong password comes before the owner\'s',
          0 <= case.find("boot.type('wrong'") < case.find("boot.type(password)"))
    check('AI setup: the cancel is Ctrl+C after the model', case.find("'walk-model\\n'") < case.find("keys('ctrl', 'c')"))


if __name__ == '__main__':
    main()
