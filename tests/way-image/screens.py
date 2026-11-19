# SPDX-License-Identifier: GPL-3.0-or-later
"""Screen detectors of the image walks, on markers of our own (brand/marker.py, our host name).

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
