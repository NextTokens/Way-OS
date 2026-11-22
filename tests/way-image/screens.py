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
import svg  # noqa: E402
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


# The Debian image's desktop (wallpaper_desktop_visible, below): the centre alone cannot tell it
# from the Overview, which Shell 48 starts the session in, so the wallpaper must show over the
# centre and over both side strips (tests/way-image/screens_test.py, and the walk's own
# screenshots).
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


# The Debian image with the brand (unit B6): GNOME draws our wallpaper (marker.py). Shell 48
# starts a session in the Overview: the workspace, smaller, with our wallpaper, at
# OVERVIEW_WORKSPACE, on a plain surround of OVERVIEW_SURROUND (both measured on the kept Debian
# walks at 1280x800). So the desktop needs the wallpaper over the centre AND both side strips;
# the Overview needs the surround on a side strip AND our wallpaper, at the workspace's size,
# over the workspace (the greeter is the same surround with its own content in the middle).
OVERVIEW_SURROUND = (34, 34, 38)
OVERVIEW_WORKSPACE = (179, 108, 1101, 661)


def wallpaper_desktop_visible(image):
    """Whether our wallpaper shows, unobscured, over the centre and both side strips."""
    image = image.convert('RGB')
    return all(marker.visible(image, region) for region in (DESKTOP_REGION, *SIDE_REGIONS))


def workspace_share(image, margin=24, tolerance=14, step=6):
    """The best share, over both variants, of a grid of points inside the Overview's workspace
    (its rounded corners left out) that match our wallpaper drawn at the workspace's size."""
    x0, y0, x1, y1 = OVERVIEW_WORKSPACE
    best = 0.0
    for variant in ('dark', 'light'):
        want = marker.expected(variant, (x1 - x0, y1 - y0))
        total = good = 0
        for y in range(y0 + margin, y1 - margin, step):
            for x in range(x0 + margin, x1 - margin, step):
                a, b = image.getpixel((x, y)), want.getpixel((x - x0, y - y0))
                total += 1
                good += max(abs(a[i] - b[i]) for i in range(3)) <= tolerance
        best = max(best, good / max(1, total))
    return best


def wallpaper_overview_visible(image, minimum=0.98, workspace=0.92):
    """Whether the Overview of our desktop shows: its surround on a side strip, our wallpaper in
    its workspace."""
    image = image.convert('RGB')
    return any(solid_share(image, region, OVERVIEW_SURROUND) >= minimum for region in SIDE_REGIONS) and \
        workspace_share(image) >= workspace


# The greeter's logo on the Debian image (the brand's dark wordmark, the login screen's logo key):
# GDM draws it at its own size (260x64) centred near the bottom; its height moves with the
# greeter's content (measured at (510, 706) on a kept Debian greeter, at (510, 692) on the B6.3
# image's walk). Matched on the wordmark's own ink, rendered here (svg.py), at every place of a
# window around (510, 700); Debian's or the earlier base's logo there does not match.
GREETER_GROUND = OVERVIEW_SURROUND
GREETER_LOGO_AT = (510, 700)


def _greeter_logo():
    values = brand.conf()
    mark = svg.flatten(svg.render(brand.source('wordmark', values, 'dark'), 260, 64), GREETER_GROUND)
    ink = [(x, y) for y in range(64) for x in range(260)
           if max(abs(a - b) for a, b in zip(mark.getpixel((x, y)), GREETER_GROUND)) > 40]
    return mark, ink[::3]


def greeter_logo_share(image, reach=(6, 20), tolerance=30):
    """The best share of the wordmark's ink points that the screen shows, over the places within
    `reach` (x, y) pixels of GREETER_LOGO_AT."""
    image = image.convert('RGB')
    mark, ink = _greeter_logo()
    best = 0.0
    for oy in range(GREETER_LOGO_AT[1] - reach[1], GREETER_LOGO_AT[1] + reach[1] + 1):
        for ox in range(GREETER_LOGO_AT[0] - reach[0], GREETER_LOGO_AT[0] + reach[0] + 1):
            good = sum(max(abs(a - b) for a, b in zip(image.getpixel((ox + x, oy + y)), mark.getpixel((x, y)))) <= tolerance
                       for x, y in ink)
            best = max(best, good / len(ink))
    return best


def greeter_logo_visible(image, minimum=0.75):
    """Whether the greeter shows our wordmark as its logo (the Debian image)."""
    return greeter_logo_share(image) >= minimum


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
