#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Self-test of the walk detectors rebased on our own markers (tests/way-image/screens.py).

New pictures are made here from the brand's own wallpaper at the walks' 1280x800 screen: the
ready desktop, the same desktop as GNOME scales the shipped 3840x2160 PNG, a terminal over it, the
Ask Bar over it, the overview's dimmed and blurred background, the greeter. The tracked evidence
of the distributor's desktop must never read as our desktop; its terminal title is read only
with its own host name. When a walk of the branded image has run, WL_BRAND_SHOTS names a folder
of its screenshots and the named ones are judged too.
"""
import io
import os
from pathlib import Path
import subprocess
import sys

from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tests/way-image'))
sys.path.insert(0, str(ROOT / 'brand'))
import screens  # noqa: E402
import phrase_image  # noqa: E402  (on the path screens.py gives)
import marker  # noqa: E402
import brand  # noqa: E402
import svg  # noqa: E402

SIZE = (1280, 800)
FONT = ImageFont.truetype('DejaVuSans.ttf', 16)


def top_bar(image):
    ImageDraw.Draw(image).rectangle((0, 0, image.width, 31), fill=(0, 0, 0))
    return image


def desktop(variant='dark'):
    return top_bar(marker.expected(variant, SIZE).copy())


def gnome_scaled(variant='dark'):
    # GNOME scales the shipped PNG to cover the screen and centres it: render the PNG's size,
    # scale with a different filter than the marker uses, crop the overflow.
    values = brand.conf()
    full = svg.flatten(svg.render(brand.source('wallpaper', values, variant), 3840, 2160),
                       svg.colour(values['NIGHT']))
    scaled = full.resize((1422, 800), Image.Resampling.BILINEAR)
    return top_bar(scaled.crop((71, 0, 71 + 1280, 800)))


def with_terminal(image, title, box=(270, 166, 1010, 666)):
    image = image.copy()
    draw = ImageDraw.Draw(image)
    draw.rectangle(box, fill=(30, 30, 30))
    draw.rectangle((box[0], box[1], box[2], box[1] + 46), fill=(48, 48, 48))
    width = draw.textlength(title, font=FONT)
    draw.text(((box[0] + box[2] - width) / 2, box[1] + 14), title, font=FONT, fill=(230, 230, 230))
    for x in (box[0] + 14, box[2] - 190, box[2] - 140, box[2] - 90, box[2] - 40):
        draw.rectangle((x, box[1] + 12, x + 22, box[1] + 34), outline=(220, 220, 220), width=2)
    return image


def with_ask_bar(image):
    image = image.copy()
    ImageDraw.Draw(image).rounded_rectangle((100, 432, 1180, 782), 18, fill=(36, 36, 40))
    return image


def overview(image):
    dim = ImageEnhance.Brightness(image.filter(ImageFilter.GaussianBlur(30))).enhance(0.55)
    # The workspace thumbnail: the desktop scaled down in the middle.
    dim.paste(image.resize((800, 500)), (240, 150))
    return dim


def greeter():
    image = Image.new('RGB', SIZE, (34, 34, 38))
    return top_bar(image)


# Before the brand, at the base this unit started from; WL_BRAND_OLD_REV overrides it.
OLD_REV = os.environ.get('WL_BRAND_OLD_REV', '1cb9c46')
OLD_EVIDENCE = ('tests/way-image/evidence/02-desktop.png', 'tests/way-image/evidence/03-terminal.png',
                'tests/way-image/evidence/04-ask.png', 'tests/way-image/evidence/08-power-dialog.png',
                'tests/way-desktop/evidence/01-desktop.png', 'tests/way-prompt/evidence/03-restored.png')
# Screens of a branded image walk and what each must read as: (desktop, terminal).
NAMED = {'02-desktop': (True, False), '03-terminal': (False, True), '04-ask': (False, False),
         '01-login': (False, False), '05-consent': (False, False), '07-approved': (True, False)}


def old_evidence():
    # This tree must be a checkout itself: a copy inside another repository would be searched in that one.
    inside = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', '--show-toplevel'], capture_output=True,
                            text=True).stdout.strip() == str(ROOT)
    if not inside:
        print(f'detector old-evidence: SKIP ({ROOT} is not a git checkout; the pre-brand screenshots are read from git)')
        return
    for path in OLD_EVIDENCE:
        result = subprocess.run(['git', '-C', str(ROOT), 'show', f'{OLD_REV}:{path}'], capture_output=True)
        if result.returncode:
            print(f'detector old-{path}: SKIP (not in {OLD_REV})')
            continue
        yield path, result.stdout


def judge_folder(folder, user, failures, label, host=None):
    for name, (want_desktop, want_terminal) in NAMED.items():
        path = folder / f'{name}.png'
        if not path.exists():
            continue
        image = Image.open(path).convert('RGB')
        if label == 'evidence' and marker.match(image, (0, 0, 1280, 800))[1] < 0.3 and name != '01-login':
            # Not yet regenerated from the branded image: nothing of ours to judge.
            print(f'detector {label}-{name}: SKIP (pre-brand screenshot)')
            continue
        check(f'{label}-{name}-desktop', screens.desktop_visible(image), want_desktop, failures)
        if want_terminal and phrase_image.FONTS == ['DejaVuSans.ttf']:
            # The branded image draws its terminal title in its own UI font (Adwaita Sans), which
            # is not tracked here: a walk dumps it into its run folder (WL_BRAND_SHOTS finds it)
            # and WL_BRAND_FONT can name it. Without it this one reading is not made.
            print(f'detector {label}-{name}-terminal: SKIP (the image\'s UI font is not given; '
                  f'set WL_BRAND_FONT to the font a walk dumped)')
            continue
        check(f'{label}-{name}-terminal', screens.terminal_visible(image, user, host), want_terminal, failures)


def check(name, actual, expected, failures):
    print(f'detector {name}: {"PASS" if actual == expected else "FAIL"} (got {actual}, want {expected})')
    if actual != expected:
        failures.append(name)


def main():
    failures = []
    user = 'wayuser'
    host = screens.host_name()
    title = f'{user}@{host}: ~'
    for variant in ('dark', 'light'):
        check(f'desktop-{variant}', screens.desktop_visible(desktop(variant)), True, failures)
    check('desktop-gnome-scaled', screens.desktop_visible(gnome_scaled()), True, failures)
    base = desktop()
    for box in ((270, 166, 1010, 666), (0, 32, 1280, 560), (67, 175, 1280, 657)):
        shot = with_terminal(base, title, box)
        check(f'terminal-{box[0]}-{box[1]}-desktop', screens.desktop_visible(shot), False, failures)
        check(f'terminal-{box[0]}-{box[1]}-title', screens.terminal_visible(shot, user), True, failures)
        check(f'terminal-{box[0]}-{box[1]}-other-user', screens.terminal_visible(shot, 'wayuser2'), False, failures)
    old = with_terminal(base, f'{user}@way-instance: ~')
    check('terminal-old-host', screens.terminal_visible(old, user), False, failures)
    check('ask-bar', screens.desktop_visible(with_ask_bar(base)), False, failures)
    check('overview', screens.desktop_visible(overview(base)), False, failures)
    check('greeter', screens.desktop_visible(greeter()), False, failures)
    check('desktop-no-terminal-title', screens.terminal_visible(base, user), False, failures)
    other = top_bar(Image.new('RGB', SIZE, (59, 91, 219)))
    check('plain-cobalt', screens.desktop_visible(other), False, failures)
    # The distributor's desktop as the evidence showed it before the brand (read from git, never
    # tracked again): never our desktop; its terminal title reads only with its own host name.
    for path, data in old_evidence():
        image = Image.open(io.BytesIO(data)).convert('RGB')
        check(f'old-{path}', screens.desktop_visible(image), False, failures)
        if path.endswith('way-image/evidence/03-terminal.png'):
            check('old-terminal-old-host', screens.terminal_visible(image, user, 'way-instance'), True, failures)
            check('old-terminal-new-host', screens.terminal_visible(image, user), False, failures)
    # The tracked U11 screens were captured with the former default hostname.
    # New walk screenshots use the hostname in the current brand configuration.
    if os.environ.get('WL_BRAND_FONT'):
        phrase_image.use_font(os.environ['WL_BRAND_FONT'])
    judge_folder(ROOT / 'tests/way-image/evidence/debian13', user, failures, 'evidence', host='waylinux')
    shots = os.environ.get('WL_BRAND_SHOTS')
    if shots:
        # The walk dumped the image's own UI font into its run folder (tests/way-image/walk.py,
        # guest_ui_font): its screenshots are read in that font too, as the walk read them.
        for folder in list(Path(shots).parents)[:2]:
            for font in sorted(folder.glob('*-Regular.ttf')):
                phrase_image.use_font(font)
                print(f'detectors: walk screenshots read in the image font {font.name} too')
        judge_folder(Path(shots), user, failures, 'walk')
    print(f'detectors: {"FAIL " + ", ".join(failures) if failures else "PASS"}')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
