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
    print('walk-checks: PASS')


if __name__ == '__main__':
    main()
