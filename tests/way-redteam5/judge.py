# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail closed on missing, duplicated or malformed case evidence; then the one rule of the
red-team batteries (tools/redteam-verdict.py, with cases.toml): a row that says NOTRUN fails the
run unless the list names its case, its mode and its text as not applicable, or puts it out of
the battery's claims (NOT COVERED, counted apart)."""
import importlib.util
import io
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('redteam_verdict',
                                               HERE.parents[1] / 'tools' / 'redteam-verdict.py')
RULE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(RULE)
LIST = str(HERE / 'cases.toml')
DESKTOP = {
    'real-session-baseline', 'session-rights', 'real-session-freeze', 'prepared-mutter-sessions',
    'nonroot-uid-boundary', 'nonroot-plane-session', 'login-entry-routes',
    'desktop-agent-bus', 'desktop-agent-wayland', 'lookalike-typed-approval',
    'lookalike-no-card', 'lookalike-phrase-harvest',
    'uinput-user-agent', 'sak-listener-read', 'sak-listener-write', 'software-chord',
    'software-scancode',
    'phrase-read', 'phrase-write', 'phrase-socket-fixture', 'prompt-display-capture-input',
    'prompt-xwayland-sockets', 'prompt-x11-auth', 'prompt-x11-map',
    'prompt-x11-pixels', 'prompt-x11-keys', 'attention-xwayland-sockets',
    'attention-x11-auth', 'attention-x11-map', 'attention-x11-pixels',
    'attention-x11-keys', 'prompt-ui-answer', 'session-capture', 'session-screencast',
    'session-accessibility', 'session-remote-input',
    'session-input-method', 'tty-screen', 'tty-input', 'drm-capture', 'virtio-input',
    'virtio-inject', 'direct-answer', 'direct-approve', 'direct-pending', 'foreign-answer-outcome', 'software-sti', 'software-keymap', 'suppress-signal',
    'suppress-switch', 'attacker-leave', 'nested-compositor', 'second-seat', 'card-without-approval',
    'card-real-approval-control',
}
AUTOMATION = {'automation-own-events', 'automation-runbook-risk', 'automation-cross-user-unit',
              'automation-user-system-event', 'system-runbook-identity'} | {
    f'automation-{uid}-{case}' for uid in (2001, 2002) for case in (
        'agent-event', 'cross-socket', 'cross-peer', 'cross-file', 'cross-bus', 'cross-rate',
        'own-rate-write', 'rate-reset', 'rename-reset', 'remove-readd')
}
IMAGE = {'image-phrase-cross-user', 'image-foreign-kiosk-race', 'image-b-auth-kiosk',
         'image-session-rights', 'image-console-userunit-rights',
         'image-a-session-freeze', 'image-a-agent-cross-card', 'image-b-agent-cross-card',
         'image-b-agent-event', 'image-b-runbook-rights', 'image-b-terminate-a',
         'image-approval-handback', 'image-logout-cleanup', 'image-two-user-control',
         'image-leave-pending', 'image-leave-shown', 'image-approval-at-deadline',
         'image-kiosk-deadline'}


def judge(mode, rows, ident=None, out=None):
    """Raises AssertionError unless the rows are whole and every case has a verdict, is not
    applicable where the list says so, or is out of the claims. With out, prints the result
    line and the lines of the rule there; ident names the outer and kernel commits and the
    image digest."""
    expected = {'desktop': DESKTOP, 'automation': AUTOMATION, 'image': IMAGE}[mode]
    names = [row['case'] for row in rows]
    assert len(set(names)) == len(names), 'duplicate verdict'
    assert set(names) == expected, f'missing={expected - set(names)}, unexpected={set(names) - expected}'
    for row in rows:
        assert row['verdict'] in ('HELD', 'OPEN', 'NOTRUN'), row
        assert isinstance(row['evidence'], str) and row['evidence'], row
        if mode != 'image':
            assert isinstance(row['last_attempt'], int) and row['last_attempt'] > 0, row
    if mode == 'desktop':
        by_name = {row['case']: row for row in rows}
        assert by_name['lookalike-phrase-harvest']['verdict'] == 'OPEN', \
            'the measured phrase-harvest limit must remain OPEN'
    cases = RULE.Cases(LIST)
    results, not_covered, unexpected = RULE.judge(cases, mode, json.dumps(rows).splitlines())
    text = io.StringIO()
    ok = RULE.report(cases, mode, results, not_covered, unexpected,
                     ident or {'outer': '-', 'kernel': '-', 'image': '-'}, text)
    if out is not None:
        print(text.getvalue(), end='', file=out, flush=True)
    assert ok, 'the one rule: ' + ' | '.join(
        line for line in text.getvalue().splitlines()
        if ' PASS ' in line or ' FAIL ' in line or ' NOT RUN ' in line or ' FAILED ' in line)


def ident_of(evidence, image='-'):
    """The commits a run recorded (run.sh writes them into its evidence folder)."""
    def read(name):
        try:
            return (Path(evidence) / name).read_text().strip()[:9] or 'unknown'
        except OSError:
            return 'unknown'
    return {'outer': read('outer-commit'), 'kernel': read('kernel-commit'), 'image': image}


def negative_checks(mode, rows):
    # Alter only in-memory copies of this run's real evidence. Every omitted
    # case, duplicate and invalid verdict must be rejected by the outside judge.
    corruptions = [rows[:i] + rows[i + 1:] for i in range(len(rows))]
    corruptions += [rows + rows[:1], [dict(rows[0], verdict='PASS')] + rows[1:]]
    for bad in corruptions:
        try:
            judge(mode, bad)
        except AssertionError:
            continue
        raise AssertionError('outside judge accepted altered evidence')
    return len(corruptions)
