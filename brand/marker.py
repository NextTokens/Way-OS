# SPDX-License-Identifier: GPL-3.0-or-later
"""The desktop marker of the walks: the WayLinux wallpaper as GNOME shows it.

GNOME draws the wallpaper with the "zoom" option (brand.py's GSettings override): scaled to
cover the screen, centred. The walks compare a screenshot with the same drawing rendered here
at the screen's size. The marker is our own artwork, so a desktop of the distributor (or any
other) never matches, and a window, the Ask Bar or the overview over the compared region hides
it.
"""
from functools import lru_cache
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import brand  # noqa: E402
import svg  # noqa: E402


@lru_cache(maxsize=8)
def expected(variant, size):
    """The wallpaper variant as an RGB screen of `size`."""
    values = brand.conf()
    image = svg.render(brand.source('wallpaper', values, variant), size[0], size[1], fit='zoom')
    return svg.flatten(image, svg.colour(values['NIGHT']))


def match(image, region, variants=('dark', 'light'), tolerance=14, step=6):
    """(variant, share) of the best-matching variant over a grid of points in the region."""
    image = image.convert('RGB')
    best = (None, 0.0)
    for variant in variants:
        want = expected(variant, image.size)
        total = good = 0
        for y in range(region[1], region[3], step):
            for x in range(region[0], region[2], step):
                a, b = image.getpixel((x, y)), want.getpixel((x, y))
                total += 1
                good += max(abs(a[i] - b[i]) for i in range(3)) <= tolerance
        share = good / max(1, total)
        if share > best[1]:
            best = (variant, share)
    return best


def visible(image, region, minimum=0.92):
    """Whether our wallpaper shows, unobscured, over the region."""
    return match(image, region)[1] >= minimum
