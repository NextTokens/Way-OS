#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side controls of the Debian image's desktop detectors (tests/way-image/screens.py,
wallpaper_desktop_visible and wallpaper_overview_visible): the brand's wallpaper as the desktop
passes; the screens the walk must not take for it fail; the Overview is told from both.

    python3 tests/way-image/screens_test.py

The screens are drawn here at the walk's size (1280x800) from the marker itself (the wallpaper
as GNOME shows it, brand/marker.py), with the colours measured on the Debian image's walk (the
Overview's and the greeter's surround (34, 34, 38); the Ask Bar's panel (24, 33, 43); the
trusted screens' (21, 38, 56)). No guest is started.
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
marker = screens.marker

SIZE = (1280, 800)
SURROUND = (34, 34, 38)
FAILED = []


def wallpaper(variant='dark'):
    return marker.expected(variant, SIZE).copy()


def screen(base=None, boxes=()):
    image = wallpaper() if base is None else (Image.new('RGB', SIZE, base) if isinstance(base, tuple) else base)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 1279, 31), fill=(0, 0, 0))  # the top bar
    for box, colour in boxes:
        draw.rectangle(box, fill=colour)
    return image


def overview(peek=False, picture=None):
    """Shell 48's Overview: the workspace, smaller, on the plain surround."""
    image = screen(SURROUND)
    image.paste((picture or wallpaper()).resize((922, 553)), (179, 108))
    if peek:
        image.paste(wallpaper().resize((87, 518)), (1192, 125))
    return image


def check(detector, name, image, expected):
    got = detector(image)
    good = got == expected
    print(f"screens test: {'ok' if good else 'FAIL'} {detector.__name__}: {name} (got={got})")
    if not good:
        FAILED.append(f'{detector.__name__}: {name}')


def main():
    for name, image, expected in (
            ("the brand's wallpaper", screen(), True),
            ('the light variant', screen(wallpaper('light')), True),
            ('the wallpaper 8 off in every channel', screen(Image.eval(wallpaper(), lambda v: min(255, v + 8))), True),
            ('the Overview', overview(), False),
            ('the Overview with the next workspace at the right', overview(True), False),
            ('a terminal over the centre', screen(boxes=[((300, 150, 980, 650), (36, 31, 49))]), False),
            ('a window over one side strip only', screen(boxes=[((0, 300, 140, 500), (250, 250, 250))]), False),
            ('the Ask Bar', screen(boxes=[((100, 433, 1180, 780), (24, 33, 43))]), False),
            ('the greeter', screen(SURROUND), False),
            ('a trusted screen', Image.new('RGB', SIZE, (21, 38, 56)), False),
            ("GNOME's default blue", screen((2, 60, 136)), False),
            ('another picture (a grey gradient)', screen(Image.linear_gradient('L').resize(SIZE).convert('RGB')), False)):
        check(screens.wallpaper_desktop_visible, name, image, expected)
    for name, image, expected in (
            ('the Overview', overview(), True),
            ('the Overview with the next workspace at the right', overview(True), True),
            ('the desktop', screen(), False),
            ('the greeter', screen(SURROUND), False),
            ('the greeter with its user list', screen(SURROUND, [((450, 250, 830, 330), (52, 52, 58)),
                                                                 ((450, 340, 830, 420), (52, 52, 58))]), False),
            ('the Overview of another picture', overview(picture=Image.new('RGB', SIZE, (40, 110, 140))), False),
            ('a terminal over the Overview', screen(overview(), [((300, 150, 980, 650), (36, 31, 49))]), False),
            ('a trusted screen', Image.new('RGB', SIZE, (21, 38, 56)), False)):
        check(screens.wallpaper_overview_visible, name, image, expected)
    # The greeter's logo (screens.greeter_logo_visible): our wordmark, drawn by GDM near the
    # bottom of the plain surround; within the reach of its measured place it passes.
    logo, _ = screens._greeter_logo()  # pylint: disable=protected-access

    def greeter(at=screens.GREETER_LOGO_AT, mark=logo):
        image = screen(SURROUND, [((450, 250, 830, 330), (52, 52, 58))])
        if mark is not None:
            image.paste(mark, at)
        return image
    other = Image.new('RGB', (260, 64), SURROUND)
    ImageDraw.Draw(other).text((40, 10), 'debian 13', fill=(200, 200, 200), font_size=40)
    logo_x, logo_y = screens.GREETER_LOGO_AT
    for name, image, expected in (
            ('our wordmark at its place', greeter(), True),
            ('our wordmark 5 pixels off sideways', greeter((logo_x + 5, logo_y)), True),
            ('our wordmark eight pixels higher', greeter((logo_x, logo_y - 8)), True),
            ('our wordmark six pixels lower', greeter((logo_x, logo_y + 6)), True),
            ('no logo', greeter(mark=None), False),
            ('another logo of text at the place', greeter(mark=other), False),
            ('our wordmark 40 pixels off sideways', greeter((logo_x + 40, logo_y)), False),
            ('our wordmark 40 pixels too high', greeter((logo_x, logo_y - 40)), False),
            ('the desktop', screen(), False)):
        check(screens.greeter_logo_visible, name, image, expected)
    # The walk's settings check (walk.py, desktop_brand): the guest's background must be the
    # brand's wallpaper, drawn with "zoom"; a stand-in guest naming anything else is refused.
    import os  # pylint: disable=import-outside-toplevel
    os.environ['WL_INSTANCE_DIST'] = 'debian'
    walk_spec = importlib.util.spec_from_file_location('image_walk', ROOT / 'tests/way-image/walk.py')
    walk = importlib.util.module_from_spec(walk_spec)
    walk_spec.loader.exec_module(walk)

    class Guest:  # pylint: disable=too-few-public-methods
        def __init__(self, uri=walk.DEBIAN_WALLPAPER, options="'zoom'"):
            self.answers = {'picture-uri': uri, 'picture-options': options}

        def command(self, command):
            return self.answers[command.rsplit(' ', 1)[1]] + '\n'
    for name, guest, good in (("the brand's wallpaper", Guest(), True),
                              ("Debian's background", Guest("'file:///usr/share/images/desktop-base/desktop-background.xml'"), False),
                              ('no picture drawn', Guest(options="'none'"), False)):
        walk.DESKTOP_BRAND.clear()
        try:
            got = walk.Boot.desktop_brand(guest)
        except AssertionError:
            got = False
        print(f"screens test: {'ok' if got == good else 'FAIL'} the walk's desktop settings: {name} (taken={got})")
        if got != good:
            FAILED.append(f'desktop settings: {name}')
    # The serial console (walk.py, serial_brand_faults): the brand's issue line and attribution
    # pass; Debian's issue line, Debian's message of the day, a base in a systemd banner, or no
    # attribution fail.
    values = screens.brand.conf(base='debian')
    ours_issue = f"{values['PRETTY_NAME']} waylinux ttyS0\n\nwaylinux login: wayuser\nPassword:\n"
    motd = '\n' + screens.brand.legal(values, 'debian') + '\n'
    prompt = 'wayuser@waylinux:~$ '
    debian_motd = ('\nThe programs included with the Debian GNU/Linux system are free software;\n'
                   'Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\n')
    for name, text, good in (
            ("the brand's console", ours_issue + motd + prompt, True),
            ("the brand's console with escapes and returns", '\x1b[0m' + ours_issue.replace('\n', '\r\n') + motd + prompt, True),
            ("Debian's issue line", 'Debian GNU/Linux 13 waylinux ttyS0\n\nwaylinux login: wayuser\n' + motd + prompt, False),
            ("Debian's message of the day", ours_issue + debian_motd + prompt, False),
            ("Debian's message of the day beside ours", ours_issue + motd + debian_motd + prompt, False),
            ('a systemd banner naming the base', 'Welcome to Debian GNU/Linux 13 (trixie)!\n' + ours_issue + motd + prompt, False),
            ('no attribution', ours_issue + '\n' + prompt, False),
            ('no issue line', motd + prompt, False)):
        got = not walk.serial_brand_faults(text)
        print(f"screens test: {'ok' if got == good else 'FAIL'} the serial console: {name} (taken={got})")
        if got != good:
            FAILED.append(f'serial console: {name}')
    print('screens test: ' + ('PASS' if not FAILED else f'FAIL ({", ".join(FAILED)})'))
    sys.exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()
