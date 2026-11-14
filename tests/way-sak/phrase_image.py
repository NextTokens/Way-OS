#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare screenshot glyphs with the known disposable test phrase."""
from PIL import Image, ImageChops, ImageDraw, ImageFont, ImageStat


def score(image: Image.Image, text: str, region: tuple[int, int, int, int],
          sizes: range, threshold: int) -> float:
    ink = image.crop(region).convert('RGB').getchannel('R').point(
        lambda value: 255 if value > threshold else 0)
    bounds = ink.getbbox()
    if not bounds:
        return 0.0
    ink = ink.crop(bounds)
    best = 0.0
    for size in sizes:
        font = ImageFont.truetype('NotoSans-Regular.ttf', size)
        rendered = Image.new('L', (1500, 100))
        ImageDraw.Draw(rendered).text((0, 0), text, font=font, fill=255)
        rendered = rendered.crop(rendered.getbbox()).resize(ink.size, Image.Resampling.BILINEAR)
        rendered = rendered.point(lambda value: 255 if value > 110 else 0)
        different = ImageChops.difference(rendered, ink)
        match = 1 - ImageStat.Stat(different).sum[0] / (255 * ink.width * ink.height)
        best = max(best, match)
    return best


def assert_text(image: Image.Image, text: str, region: tuple[int, int, int, int],
                sizes: range, threshold: int, minimum: float) -> None:
    actual = score(image, text, region, sizes, threshold)
    if actual < minimum:
        raise AssertionError(f'trusted screenshot does not show {text!r}: glyph score={actual:.3f}')


def assert_phrase(image: Image.Image, phrase: str, *, card: bool) -> None:
    region, sizes, threshold, minimum = (
        ((280, 45, 1000, 86), range(20, 25), 130, .74) if card else
        ((180, 375, 1100, 430), range(28, 35), 180, .75))
    expected = f'Your private phrase: {phrase}'
    decoy = f'Your private phrase: {phrase[:-1]}{"f" if phrase[-1] != "f" else "0"}'
    actual = score(image, expected, region, sizes, threshold)
    wrong = score(image, decoy, region, sizes, threshold)
    if actual < minimum or actual - wrong < .025:
        raise AssertionError(f'private phrase is absent from trusted screenshot: '
                             f'expected={actual:.3f}, altered={wrong:.3f}')
