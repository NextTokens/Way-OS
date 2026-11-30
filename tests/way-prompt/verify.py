#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pixel and kernel-outcome judge; no product/UI testing entry points."""
import json
import re
import sys
from pathlib import Path
from PIL import Image, ImageChops, ImageOps
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'way-sak'))
from phrase_image import assert_text_in_band, text_score

def button_ink(image):
    # Buttons use dark glyphs. Read inverted green so both the white waiting
    # surface and the green armed surface stay below the glyph threshold.
    green = ImageOps.invert(image.crop((590, 430, 1100, 650))).getchannel('G')
    return Image.merge('RGB', (green, green, green))

def card_state(image, name):
    # The state line (left) and the deadline line (right) share one row
    # between the identity lines and the request-data panel.
    state = max(text_score(image, 'Card state: PENDING', (80, y, 640, y + 26), 20, 180)
                for y in range(200, 330))
    assert state >= .95, f'{name}: pending state line missing ({state:.3f})'
    deadline = max((max(text_score(image, f'Expires in {n} s', (640, y, 1200, y + 26), 20, 180)
                        for y in range(200, 330)), n) for n in range(1, 121))
    assert deadline[0] >= .95, f'{name}: deadline line missing ({deadline[0]:.3f})'

def closing(image, name, state):
    assert image.getpixel((20, 20)) == (21, 38, 56), f'{name}: not on prompt display'
    assert_text_in_band(image, 'Trusted screen closing.', 300, 425, 30)
    assert_text_in_band(image, 'Next is your ordinary desktop; it cannot speak for the system.',
                        370, 490, 30)
    assert_text_in_band(image, f'Card state: {state}', 400, 520, 30)

def verify(run):
    images = {p.stem: Image.open(p).convert('RGB') for p in (run / 'screenshots').glob('*.png')}
    assert len(images) == 12 and all(im.size == (1280, 800) for im in images.values())
    prompt = images['04-isolated']
    for line in (
        'This screen shows your private phrase. A screen without it is not the system’s.',
        'On a supported keyboard, Ctrl+Alt+F10 brings the real screen from anywhere.',
        'Approvals and phrase changes never ask for your password or phrase in a desktop window.',
        'Change your phrase only on the attention screen. Your old phrase is never requested.',
    ):
        assert_text_in_band(prompt, line, 670, 795, 18)
    # The card's final state is the closing frame's last line: Enter refused the
    # first card, the mouse approved the second.
    closing(images['10-card-notice'], '10-card-notice', 'REFUSED')
    closing(images['11-approved-notice'], '11-approved-notice', 'APPROVED')
    results = run / 'results'
    audit = (results / 'audit-check.txt').read_text()
    identities = re.findall(r'AUDIT REQUESTER ticket=(\d+) principal=(\d+) acts_for=(\d+)', audit)
    assert len(identities) == 2 and [row[0] for row in identities] == ['1', '2']
    denied = dict(principal=identities[0][1], acts_for=identities[0][2])
    approved_id = dict(principal=identities[1][1], acts_for=identities[1][2])
    assert int(denied['principal']) > 0 and int(approved_id['principal']) > 0
    assert denied['acts_for'] == approved_id['acts_for']
    account = (results / 'expected-user').read_text().strip()
    for name in ('02-waiting', '02-prompt-deny', '04-isolated', '05-armed', '08-vt-switch-refused', '09-wrong-noun'):
        im = images[name]
        assert im.getpixel((20, 20)) == (21, 38, 56), f'{name}: not on prompt display'
        who = denied if name in ('02-waiting', '02-prompt-deny') else approved_id
        assert_text_in_band(im, f"Requesting agent: Way principal #{who['principal']}", 170, 400, 20)
        assert_text_in_band(im, f"Acts for user: {account} (UID {who['acts_for']})", 195, 430, 20)
        heading = 'REQUEST DETAILS - requester supplied data'
        assert max(text_score(im, heading, (80, y, 1200, y + 22), 16, 180)
                   for y in range(200, 419)) >= .95, f'{name}: request-data heading missing'
        card_state(im, name)
    # A requester can put an identity-looking name only in the request-data panel.
    assert_text_in_band(images['02-prompt-deny'], 'Args: Agent-ROOT', 250, 500, 19)
    assert account != 'Agent-ROOT'
    assert_text_in_band(button_ink(images['02-waiting']),
                        'APPROVE - waiting', 0, 220, 21)
    assert_text_in_band(images['02-prompt-deny'],
                        'Wait for the approval to arm', 510, 670, 16)
    assert_text_in_band(images['09-wrong-noun'],
        'No approval sent; type the verb noun to approve.', 510, 670, 16)
    try:
        assert_text_in_band(images['05-armed'],
            'No approval sent; type the verb noun to approve.', 510, 670, 16)
    except AssertionError:
        pass
    else:
        raise AssertionError('status did not clear after typing again')
    assert_text_in_band(button_ink(images['05-armed']),
                        'APPROVE - ARMED', 0, 220, 21)
    for line in ('Risk: SYSTEM', 'Verb: service.restart', 'Args: way-w1-harmless',
                 'Reason: Restart a service requested by this session'):
        assert_text_in_band(prompt, line, 250, 500, 19)
    # Ignore GNOME's changing clock; the background must return exactly.
    background = (80, 100, 1100, 700)
    for name in ('03-restored', '07-fallback'):
        assert not ImageChops.difference(images['01-desktop'].crop(background), images[name].crop(background)).getbbox(), f'{name}: desktop not restored'
    assert images['06-lookalike-no-token'].getpixel((30, 30))[0] > 220
    log = (results / 'presenter.log').read_text()
    logged = re.findall(r'identity task=\d+ principal=(\d+) acts_for=(\d+)', log)
    assert logged[:2] == [(denied['principal'], denied['acts_for']),
                          (approved_id['principal'], approved_id['acts_for'])]
    pending = [int(n) for n in re.findall(r'state task=\d+ Card state: PENDING Expires in (\d+) s', log)]
    assert len(pending) >= 2 and all(1 <= n <= 120 for n in pending), pending
    finals = re.findall(r'state task=\d+ final (Card state: [A-Z]+)', log)
    assert finals[:2] == ['Card state: REFUSED', 'Card state: APPROVED'], finals
    early = re.search(r'action=APPROVE result=0 age_ms=(\d+) status=Wait for the approval to arm', log)
    assert early and int(early[1]) < 600
    approved = re.findall(r'action=APPROVE result=1 age_ms=(\d+) status=Approved', log)
    assert len(approved) == 1 and int(approved[0]) >= 600
    assert log.count('action=DENY result=1') == 2 and 'type the verb noun' in log
    assert (results / 'starts').read_text().splitlines() == ['start', 'start']
    assert 'outcome status=-11' in (results / 'denied.log').read_text()
    assert 'outcome status=-11' in (results / 'fallback.log').read_text()
    outcome = (results / 'approved.log').read_text()
    assert 'outcome status=0' in outcome and outcome.count('repoll status=0') == 2
    assert (results / 'baseline.log').read_text().count('REACHABLE') == 3
    assert (results / 'unconfined-sockets.log').read_text().count('DENIED') == 4
    devices = (results / 'unconfined-devices.log').read_text()
    assert devices.count('errno=13') == 5
    assert (results / 'confined.log').read_text().count('DENIED') == 4
    assert 'Access denied' in (results / 'switch-attack.log').read_text() or 'Rejected send message' in (results / 'switch-attack.log').read_text()
    assert 'Operation not permitted' in (results / 'signal-attack.log').read_text()
    assert 'VTNr=8' in (results / 'prompt-session.txt').read_text()
    assert 'Active=yes' in (results / 'prompt-session.txt').read_text()
    assert 'Active=no' in (results / 'desktop-session.txt').read_text()
    assert 'FreezerState=frozen' in (results / 'freeze.txt').read_text()
    protocol = (results / 'protocols.txt').read_text()
    for name in ('zwlr_screencopy_manager_v1', 'zwp_virtual_keyboard_manager_v1', 'zwlr_virtual_pointer_manager_v1'):
        assert name in protocol
    bus = (results / 'logind-bus.txt').read_text()
    assert 'Member=PauseDevice' in bus and 'Member=ResumeDevice' in bus
    assert 'AUDIT PASS issued=3 shown=3 denied=2 approved=1 redeemed=1 failures=1 dropped=0' in (results / 'audit-check.txt').read_text()
    assert 'UNANCHORED: the chain is whole' in (results / 'audit.txt').read_text()
    evidence = dict(screenshots=len(images), early_click_ms=int(early[1]), successful_approvals=1, card_states=['PENDING', 'REFUSED', 'APPROVED'],
        service_restarts=1, repeat_polls=2, kernel_denials=2, audited_session_failures=1,
        prompt_vt=8, desktop_frozen=True, desktop_restored=True, unconfined_socket_denials=4,
        unconfined_device_denials=5, confined_socket_denials=4, logind_pause_resume_observed=True,
        vt_shortcut_refused=True, lookalike_yields_no_token=True, chain='whole, unanchored')
    (results / 'outside-judge.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print('prompt outside pixel and outcome checks: PASS', evidence)
    return evidence

if __name__ == '__main__':
    verify(Path(sys.argv[1]))
