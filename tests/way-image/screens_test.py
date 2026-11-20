#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side controls of the Debian image's desktop detector (tests/way-image/screens.py,
solid_desktop_visible): the plain desktop passes; the screens the walk must not take for it fail.

    python3 tests/way-image/screens_test.py

The screens are drawn here with the colours and places measured on the Debian image's walk
(1280x800; background #023c88, drawn as (2, 60, 136); the Overview's surround (34, 34, 38); the
Ask Bar's panel (24, 33, 43); the trusted screens' (21, 38, 56)). No guest is started.
"""
import importlib.util
from pathlib import Path
import sys

from PIL import Image, ImageDraw

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('screens', ROOT / 'tests/way-image/screens.py')
screens = importlib.util.module_from_spec(spec)
spec.loader.exec_module(screens)

COLOUR = screens.parse_colour("'#023c88'")
DRAWN = (2, 60, 136)
FAILED = []


def screen(fill=DRAWN, boxes=()):
    image = Image.new('RGB', (1280, 800), fill)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 1279, 31), fill=(0, 0, 0))  # the top bar
    for box, colour in boxes:
        draw.rectangle(box, fill=colour)
    return image


def case(name, image, expected):
    got = screens.solid_desktop_visible(image, COLOUR)
    good = got == expected
    print(f"screens test: {'ok' if good else 'FAIL'} {name} (visible={got})")
    if not good:
        FAILED.append(name)


def main():
    case('the colour parses as gsettings prints it', screen(), True)
    case('the plain desktop', screen(), True)
    case('the plain desktop, drawn 4 off the colour', screen((6, 64, 132)), True)
    case('another colour, 10 off', screen((12, 70, 146)), False)
    # Shell 48's Overview: the workspace view in the colour, its surround darkened.
    overview = screen((34, 34, 38), [((179, 108, 1101, 660), DRAWN)])
    # As the Debian image's walk shows it: the next workspace's edge at the right.
    overview_peek = screen((34, 34, 38), [((179, 108, 1101, 660), DRAWN), ((1192, 125, 1279, 643), DRAWN)])
    case('the Overview (same colour over the centre)', overview, False)
    case('the Overview with the next workspace at the right', overview_peek, False)
    case('a terminal over the centre', screen(boxes=[((300, 150, 980, 650), (36, 31, 49))]), False)
    case('a light terminal over the centre', screen(boxes=[((300, 150, 980, 650), (250, 250, 250))]), False)
    case('the Ask Bar', screen(boxes=[((100, 433, 1180, 780), (24, 33, 43))]), False)
    case('a window over one side strip only', screen(boxes=[((0, 300, 140, 500), (250, 250, 250))]), False)
    case('the greeter', screen((34, 34, 38)), False)
    case('a trusted screen', Image.new('RGB', (1280, 800), (21, 38, 56)), False)
    # The Overview detector (the walk leaves the Overview with Esc only at a session's start).
    for name, image, expected in (('the Overview', overview, True), ('the Overview with the next workspace', overview_peek, True),
                                  ('the plain desktop', screen(), False),
                                  ('the greeter', screen((34, 34, 38)), False),
                                  ('a terminal over the Overview', screen((34, 34, 38), [
                                      ((179, 108, 1101, 660), DRAWN), ((300, 150, 980, 650), (36, 31, 49))]), False)):
        got = screens.overview_visible(image, COLOUR)
        print(f"screens test: {'ok' if got == expected else 'FAIL'} Overview detector: {name} (overview={got})")
        if got != expected:
            FAILED.append(f'Overview detector: {name}')
    # The walk's reference colour is pinned, and the guest's answer must equal it (walk.py,
    # desktop_colour): a stand-in guest that names another colour is refused.
    import os  # pylint: disable=import-outside-toplevel
    os.environ['WL_INSTANCE_DIST'] = 'debian'
    walk_spec = importlib.util.spec_from_file_location('image_walk', ROOT / 'tests/way-image/walk.py')
    walk = importlib.util.module_from_spec(walk_spec)
    walk_spec.loader.exec_module(walk)

    class Guest:  # pylint: disable=too-few-public-methods
        def __init__(self, colour, options="'none'"):
            self.answers = {'picture-options': options, 'primary-color': f"'{colour}'"}

        def command(self, command):
            return self.answers[command.rsplit(' ', 1)[1]] + '\n'
    for name, guest, good in (('the pinned colour', Guest('#023c88'), True),
                              ('another colour named by the guest', Guest('#112233'), False),
                              ('a picture drawn', Guest('#023c88', "'zoom'"), False)):
        walk.DESKTOP_COLOUR.clear()
        try:
            got = walk.Boot.desktop_colour(guest) == COLOUR
        except AssertionError:
            got = False
        print(f"screens test: {'ok' if got == good else 'FAIL'} the walk's desktop colour: {name} (taken={got})")
        if got != good:
            FAILED.append(f'desktop colour: {name}')
    try:
        screens.parse_colour("'not a colour'")
        FAILED.append('a malformed colour is refused')
        print('screens test: FAIL a malformed colour is refused')
    except ValueError:
        print('screens test: ok a malformed colour is refused')
    print('screens test: ' + ('PASS' if not FAILED else f'FAIL ({", ".join(FAILED)})'))
    sys.exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()
