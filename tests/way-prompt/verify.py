#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pixel and kernel-outcome judge; no product/UI testing entry points."""
import json
import re
import sys
from pathlib import Path
from PIL import Image, ImageChops
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'way-sak'))
from phrase_image import assert_text_in_band

def verify(run):
    images = {p.stem: Image.open(p).convert('RGB') for p in (run / 'screenshots').glob('*.png')}
    assert len(images) == 10 and all(im.size == (1280, 800) for im in images.values())
    title_and_card = (240, 175, 1040, 450)
    prompt = images['04-isolated']
    for line in (
        'This screen shows your private phrase. A screen without it is not the system’s.',
        'On a supported keyboard, Ctrl+Alt+F10 brings the real screen from anywhere.',
        'Approvals and phrase changes never ask for your password or phrase in a desktop window.',
        'Change your phrase only on the attention screen. Your old phrase is never requested.',
    ):
        assert_text_in_band(prompt, line, 670, 795, 18)
    notice = images['10-card-notice']
    assert notice.getpixel((20, 20)) == (21, 38, 56)
    assert_text_in_band(notice, 'Trusted screen closing.', 300, 425, 30)
    assert_text_in_band(notice, 'Next is your ordinary desktop; it cannot speak for the system.',
                        370, 490, 30)
    for name in ('02-prompt-deny', '04-isolated', '05-armed', '08-vt-switch-refused', '09-wrong-noun'):
        im = images[name]
        assert im.getpixel((20, 20)) == (21, 38, 56), f'{name}: not on prompt display'
        assert not ImageChops.difference(im.crop(title_and_card), prompt.crop(title_and_card)).getbbox(), f'{name}: card obscured'
    # Title plus Risk, Verb, Args and Reason must have visible text strokes.
    for rect in [(320, 190, 960, 220), (240, 292, 420, 311), (240, 319, 520, 339),
                 (240, 346, 580, 365), (240, 373, 1020, 393)]:
        assert sum(r > 180 and g > 180 and b > 180 for r, g, b in prompt.crop(rect).getdata()) > 60
    # Ignore GNOME's changing clock; the background must return exactly.
    background = (80, 100, 1100, 700)
    for name in ('03-restored', '07-fallback'):
        assert not ImageChops.difference(images['01-desktop'].crop(background), images[name].crop(background)).getbbox(), f'{name}: desktop not restored'
    assert images['06-lookalike-no-token'].getpixel((30, 30))[0] > 220
    results = run / 'results'
    log = (results / 'presenter.log').read_text()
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
    evidence = dict(screenshots=len(images), early_click_ms=int(early[1]), successful_approvals=1,
        service_restarts=1, repeat_polls=2, kernel_denials=2, audited_session_failures=1,
        prompt_vt=8, desktop_frozen=True, desktop_restored=True, unconfined_socket_denials=4,
        unconfined_device_denials=5, confined_socket_denials=4, logind_pause_resume_observed=True,
        vt_shortcut_refused=True, lookalike_yields_no_token=True, chain='whole, unanchored')
    (results / 'outside-judge.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print('prompt outside pixel and outcome checks: PASS', evidence)
    return evidence

if __name__ == '__main__':
    verify(Path(sys.argv[1]))
