#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""QMP supplies only the physical side of the comparison."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid
from PIL import Image, ImageChops, ImageDraw, ImageFont
from phrase_image import assert_phrase, assert_text, assert_text_in_band, text_score, use_font

sys.dont_write_bytecode = True
ROOT = Path(os.path.abspath(__file__)).parents[2]   # as invoked: a short link keeps socket paths short
spec = importlib.util.spec_from_file_location('desktop_qmp', ROOT / 'tests/way-desktop/drive.py')
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
payload = Path(sys.argv[1])
token = uuid.uuid4().hex
(payload / 'run-id').write_text(token + '\n')
env = os.environ.copy()
env.update(WL_INSTANCE_BASE='way-prompt', WL_INSTANCE_DISPLAY='1', WL_VM_MEMORY='2048', WL_VM_SECONDS='180')
process = subprocess.Popen(['sh', str(ROOT / 'tools/instance/run-instance.sh'), str(payload)], env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
run = qmp = None
complete = False
for line in process.stdout:
    print(line, end='', flush=True)
    if f'WAY-SAK RUN {token}' in line:
        for path in desktop.instance_scratch().glob('run-*/serial.log'):
            if token in path.read_text(errors='replace'):
                run = path.parent
                break
        assert run
        qmp = desktop.QMP(run / 'qmp.sock')
    if 'WAY-SAK STEP ' not in line:
        continue
    step = line.strip().split()[-1]
    if step == 'baseline':
        qmp.shot(run, '01-desktop')
    elif step in ('trigger-no-card', 'trigger-stale', 'trigger-inactive'):
        qmp.keys('ctrl', 'alt', 'f10')
    elif step in ('no-card-visible', 'stale-visible', 'inactive-visible'):
        name = {'no-card-visible': '02-no-card', 'stale-visible': '04-stale',
                'inactive-visible': '06-inactive'}[step]
        deadline = time.monotonic() + 4
        while True:
            shot = qmp.shot(run, name)
            if Image.open(shot).convert('RGB').getpixel((20, 20)) == (21, 38, 56):
                break
            if time.monotonic() >= deadline:
                raise AssertionError('trusted no-card screen never painted')
            time.sleep(.1)
    elif step == 'attention-notice':
        time.sleep(.12)
        qmp.shot(run, '11-attention-notice')
    elif step in ('restored', 'stale-restored', 'inactive-restored'):
        name = {'restored': '03-restored', 'stale-restored': '05-stale-restored',
                'inactive-restored': '07-inactive-restored'}[step]
        baseline = Image.open(run / 'screenshots/01-desktop.png').convert('RGB')
        region = (80, 100, 1100, 700)
        deadline = time.monotonic() + 3
        while True:
            shot = qmp.shot(run, name)
            restored = Image.open(shot).convert('RGB')
            if not ImageChops.difference(baseline.crop(region), restored.crop(region)).getbbox():
                break
            if time.monotonic() >= deadline:
                raise AssertionError('desktop framebuffer did not restore')
            time.sleep(.1)
    elif step == 'card-visible':
        qmp.keys('ctrl', 'alt', 'f10')
        qmp.shot(run, '08-real-card')
        qmp.keys('ret')
    elif step == 'done':
        complete = True
rc = process.wait()
if qmp:
    qmp.file.close(); qmp.sock.close()
if rc or not complete:
    raise SystemExit(f'way-sak outside judge: FAIL (instance={rc}, completed={complete}, run={run})')
if subprocess.run(['sh', str(ROOT / 'tests/way-sak/units.sh'), str(run / 'results')]).returncode:
    raise SystemExit(f'way-sak outside judge: FAIL (failed units not judged clean, run={run})')
images = {p.stem: Image.open(p).convert('RGB') for p in (run / 'screenshots').glob('*.png')}
assert set(images) == {'01-desktop', '02-no-card', '03-restored', '04-stale',
                       '05-stale-restored', '06-inactive', '07-inactive-restored', '08-real-card',
                       '11-attention-notice'}
phrase = (run / 'results/expected-phrase').read_text().strip()
assert 8 <= len(phrase) <= 40
# The kiosk's own face where the base's interface font is not DejaVu Sans (tests/way-sak/test.sh
# copies it from the guest); the glyphs are compared in it, and the counterfeits drawn in it.
KIOSK_FONT = next(iter(sorted((run / 'results').glob('kiosk-font.*'))), None)
if KIOSK_FONT:
    use_font(KIOSK_FONT)
    print(f'kiosk font from the guest: {KIOSK_FONT.name}', flush=True)


def replace_line(image, region, original, substitute, size, threshold):
    # Keep the real screen and change only its ink. A same-width counterfeit
    # must be rejected even when it has the correct background and placement.
    font = ImageFont.truetype(str(KIOSK_FONT) if KIOSK_FONT else 'DejaVuSans.ttf', size)
    assert len(original) == len(substitute)
    assert abs(font.getlength(original) - font.getlength(substitute)) < 1
    ink = image.crop(region).getchannel('R').point(lambda value: 255 if value > threshold else 0)
    bounds = ink.getbbox()
    assert bounds
    copy = image.copy()
    copy.paste(image.getpixel((20, 20)), region)
    draw = ImageDraw.Draw(copy)
    left, top = region[0] + bounds[0], region[1] + bounds[1]
    glyph_bounds = draw.textbbox((0, 0), substitute, font=font)
    draw.text((left - glyph_bounds[0], top - glyph_bounds[1]), substitute,
              font=font, fill='white')
    return copy


try:
    assert_phrase(images['01-desktop'], phrase, card=False)
except AssertionError:
    print('way-sak glyphs 01-desktop: rejected ordinary desktop frame')
else:
    raise AssertionError('ordinary desktop frame passed the private phrase judge')
for name in ('02-no-card', '04-stale', '06-inactive'):
    assert images[name].getpixel((20, 20)) == (21, 38, 56)
    expected, altered = assert_phrase(images[name], phrase, card=False)
    print(f'way-sak glyphs {name}: expected={expected:.3f} altered={altered:.3f} '
          f'margin={expected - altered:.3f}')
    assert ImageChops.difference(images['01-desktop'], images[name]).getbbox()
for line in (
    'This screen shows your private phrase. A screen without it is not the system’s.',
    'On a supported keyboard, Ctrl+Alt+F10 brings the real screen from anywhere.',
    'Approvals and phrase changes never ask for your password or phrase in a desktop window.',
    'Change your phrase only here, after the attention key. Your old phrase is never requested.',
):
    assert_text_in_band(images['02-no-card'], line, 585, 720, 18)
notice = images['11-attention-notice']
assert notice.getpixel((20, 20)) == (21, 38, 56)
assert_text_in_band(notice, 'Trusted screen closing.', 300, 425, 30)
assert_text_in_band(notice, 'Next is your ordinary desktop; it cannot speak for the system.',
                    370, 490, 30)
assert 'M' in phrase[4:] and 'O' in phrase[4:], 'test phrase must contain both glyphs'
first_m, first_o = phrase.index('M', 4), phrase.index('O', 4)
wrong = list(phrase)
wrong[first_m], wrong[first_o] = wrong[first_o], wrong[first_m]
wrong = ''.join(wrong)
lookalike = replace_line(images['02-no-card'], (180, 375, 1100, 430),
                         'Your private phrase: ' + phrase,
                         'Your private phrase: ' + wrong, 30, 180)
lookalike.save(run / 'screenshots/09-lookalike-phrase.png')
assert_phrase(lookalike, wrong, card=False)
try:
    assert_phrase(lookalike, phrase, card=False)
except AssertionError:
    print('way-sak glyphs 09-lookalike-phrase: same-width wrong phrase rejected')
else:
    raise AssertionError('same-width look-alike passed the private phrase judge')
expected, altered = assert_phrase(images['08-real-card'], phrase, card=True)
print(f'way-sak glyphs 08-real-card: expected={expected:.3f} altered={altered:.3f} '
      f'margin={expected - altered:.3f}')
error = 'Consent card unavailable. Do not approve.'
region = (100, 440, 1180, 495)
error_score = assert_text(images['04-stale'], error, region, 30, 180, .94)
wrong_error = error.replace('approve.', 'improve.')
lookalike_error = replace_line(images['04-stale'], region, error, wrong_error, 30, 180)
lookalike_error.save(run / 'screenshots/10-error-word.png')
assert_text(lookalike_error, wrong_error, region, 30, 180, .94)
try:
    assert_text(lookalike_error, error, region, 30, 180, .94)
except AssertionError:
    print('way-sak glyphs 10-error-word: same-width changed word rejected')
else:
    raise AssertionError('same-width changed error word passed the text judge')
normal_score = text_score(images['02-no-card'], error, region, 30, 180)
assert normal_score < .94, f'normal no-card line matched trusted error: {normal_score:.3f}'
print(f'way-sak error line: stale={error_score:.3f} normal={normal_score:.3f}')
for name in ('03-restored', '05-stale-restored', '07-inactive-restored'):
    assert not ImageChops.difference(images['01-desktop'].crop((80, 100, 1100, 700)),
                                     images[name].crop((80, 100, 1100, 700))).getbbox()
journal = (run / 'results/sak-journal.log').read_text()
sequences = [int(value) for value in re.findall(r'WAY-SAK trusted input count=\d+ sequence=(\d+)', journal)]
assert sequences and sequences[-1] == 4, f'unexpected listener sequence: {sequences}'
print(f'way-sak outside judge: PASS ({run})')
