# SPDX-License-Identifier: GPL-3.0-or-later
"""Screen detectors of the image walks, on markers of our own (brand/marker.py, our host name),
and on the Debian image, which has no brand yet, on the background's plain colour.

The desktop is ready when the WayLinux wallpaper shows unobscured over the centre of the
screen: an open terminal, the Ask Bar (its lower half), the overview, a dialog or the greeter
hide or change it. A terminal is ready when its title, user@host with the brand's host name,
is read in the header band wherever the window was placed.
"""
from pathlib import Path
import sys

from PIL import Image, ImageOps

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'brand'))
sys.path.insert(0, str(ROOT / 'tests/way-sak'))
import brand  # noqa: E402
import marker  # noqa: E402
from phrase_image import text_score  # noqa: E402

# The region the old emblem detector read: under an opened terminal and the Ask Bar.
DESKTOP_REGION = (480, 240, 800, 560)
# Rows where a terminal's header title can be, and its glyph size.
TITLE_ROWS = (32, 320)
TITLE_SIZE = 16


def host_name():
    return brand.conf()['DEFAULT_HOSTNAME']


def desktop_visible(image):
    return marker.visible(image, DESKTOP_REGION)


# The Debian image has no wallpaper picture until the brand (unit B6): GNOME draws the background's
# own colour (picture-options 'none'; the walk reads the colour from the image's settings). The
# centre alone cannot tell the desktop from the Overview, which Shell 48 starts the session in:
# its workspace view shows the same colour over the centre, but what is around it is darkened. So
# the colour must show over the centre and over both side strips: the Overview (sides dark), an
# open terminal or the Ask Bar (centre covered), the greeter and the trusted screens (no colour)
# all fail it (tests/way-image/screens_test.py, and the walk's own screenshots).
SIDE_REGIONS = ((0, 200, 150, 600), (1130, 200, 1280, 600))


def solid_share(image, region, colour, tolerance=6, step=6):
    """The share of a grid of points in the region whose pixel is the colour."""
    total = good = 0
    for y in range(region[1], region[3], step):
        for x in range(region[0], region[2], step):
            pixel = image.getpixel((x, y))
            total += 1
            good += max(abs(a - b) for a, b in zip(pixel, colour)) <= tolerance
    return good / max(1, total)


def solid_desktop_visible(image, colour, minimum=0.98):
    """Whether the plain desktop of the given colour shows, unobscured, over the centre and both
    side strips (the Debian image, before the brand)."""
    image = image.convert('RGB')
    return all(solid_share(image, region, colour) >= minimum
               for region in (DESKTOP_REGION, *SIDE_REGIONS))


def overview_visible(image, colour, minimum=0.98):
    """Whether the Overview shows (Shell 48 starts a session in it): the colour over the centre
    (its workspace view), not over a side strip (darkened around it; the next workspace's edge
    may show in the right one)."""
    image = image.convert('RGB')
    return solid_share(image, DESKTOP_REGION, colour) >= minimum and \
        any(solid_share(image, region, colour) < .5 for region in SIDE_REGIONS)


def parse_colour(text):
    """'#rrggbb' (as gsettings prints it, quoted) -> (r, g, b)."""
    import re  # pylint: disable=import-outside-toplevel
    match = re.search(r"'#([0-9a-fA-F]{6})'", text)
    if not match:
        raise ValueError(f'no colour in {text!r}')
    value = match[1]
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def _clusters(ink, gap):
    """Column ranges of ink separated by more than `gap` empty columns."""
    width, height = ink.size
    data = ink.tobytes()
    columns = [any(data[y * width + x] for y in range(height)) for x in range(width)]
    runs, start, last = [], None, None
    for x, filled in enumerate(columns):
        if filled:
            if start is None or x - last > gap:
                if start is not None:
                    runs.append((start, last + 1))
                start = x
            last = x
    if start is not None:
        runs.append((start, last + 1))
    return runs


def title_visible(image, title, threshold=160, rows=TITLE_ROWS, size=TITLE_SIZE):
    """Whether one line reads `title` alone in its run of ink, anywhere in the rows: light on a
    dark header (the dark style) or dark on a light one (GNOME's default style, as the WayLinux
    image shows its terminal: the stack's walk screenshot 03-terminal-ready.png)."""
    image = image.convert('RGB')
    return any(_title_in(view, title, threshold, rows, size) for view in (image, ImageOps.invert(image)))


def _title_in(image, title, threshold, rows, size):
    band = size + 7
    for y in range(rows[0], rows[1] - band, 2):
        ink = image.crop((0, y, image.width, y + band)).getchannel('R').point(
            lambda v: 255 if v > threshold else 0)
        if not ink.getbbox():
            continue
        for left, right in _clusters(ink, 24):
            if right - left < 40:
                continue
            region = (max(0, left - 2), y, min(image.width, right + 2), y + band)
            if text_score(image, title, region, size, threshold) > .9:
                return True
    return False


def terminal_visible(image, user='wayuser', host=None):
    return title_visible(image, f'{user}@{host or host_name()}: ~')


def open_image(path):
    return Image.open(path).convert('RGB')


# GNOME's accent colours by name (libadwaita's named accents); brand.conf ACCENT_NAME picks one.
ACCENTS = {'blue': (53, 132, 228), 'teal': (33, 144, 164), 'green': (58, 148, 74),
           'yellow': (200, 136, 0), 'orange': (237, 91, 0), 'red': (230, 45, 66),
           'pink': (213, 97, 153), 'purple': (145, 65, 172), 'slate': (111, 131, 150)}


def accent():
    return ACCENTS[brand.conf()['ACCENT_NAME']]


def accent_pixel(pixel, tolerance=70):
    """Whether a pixel is the brand's accent (a focus border drawn with some blending)."""
    return max(abs(a - b) for a, b in zip(pixel, accent())) <= tolerance
