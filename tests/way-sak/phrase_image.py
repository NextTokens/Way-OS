#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the disposable phrase from the actual trusted-screen glyphs."""
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont, ImageStat


def score(image: Image.Image, text: str, region: tuple[int, int, int, int],
          sizes: range, threshold: int) -> float:
    """Loose whole-line check for the fixed stale-screen error message."""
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


def _count(ink: Image.Image) -> int:
    return ink.histogram()[255]


def _glyph_scores(image: Image.Image, phrase: str, *, card: bool) -> list[float]:
    # GTK uses DejaVu Sans at 30 px on the SAK screen and 21 px on the card.
    # These regions exclude every other white label.
    region = (280, 45, 1000, 86) if card else (180, 375, 1100, 430)
    threshold = 130 if card else 180
    ink = image.crop(region).convert('RGB').getchannel('R').point(
        lambda value: 255 if value > threshold else 0)
    bounds = ink.getbbox()
    if not bounds:
        return [0.0] * len(phrase)
    ink = ink.crop(bounds)
    font = ImageFont.truetype('DejaVuSans.ttf', 21 if card else 30)
    prefix = 'Your private phrase: '
    line = prefix + phrase
    rendered = Image.new('L', (1500, 100))
    ImageDraw.Draw(rendered).text((0, 0), line, font=font, fill=255)
    rendered = rendered.crop(rendered.getbbox())
    if abs(rendered.width - ink.width) > 3 or abs(rendered.height - ink.height) > 1:
        return [0.0] * len(phrase)
    # Pango and Pillow differ by a few pixels in accumulated advances. Compare
    # each glyph locally, allowing four pixels of horizontal placement and one
    # pixel of antialiasing tolerance.
    rendered = rendered.resize(ink.size, Image.Resampling.BILINEAR).point(
        lambda value: 255 if value > 110 else 0)
    scale = ink.width / font.getlength(line)
    scores = []
    for index in range(len(phrase)):
        left = round(font.getlength(prefix + phrase[:index]) * scale) - 1
        right = round(font.getlength(prefix + phrase[:index + 1]) * scale) + 1
        best = 0.0
        for offset in range(-4, 5):
            start = max(0, left, -offset)
            end = min(ink.width, right, ink.width - offset)
            if end <= start:
                continue
            observed = ink.crop((start + offset, 0, end + offset, ink.height))
            reference = rendered.crop((start, 0, end, ink.height))
            observed_near = observed.filter(ImageFilter.MaxFilter(3))
            reference_near = reference.filter(ImageFilter.MaxFilter(3))
            recall = _count(ImageChops.multiply(reference, observed_near)) / max(1, _count(reference))
            precision = _count(ImageChops.multiply(observed, reference_near)) / max(1, _count(observed))
            best = max(best, (recall + precision) / 2)
        scores.append(best)
    return scores


def assert_phrase(image: Image.Image, phrase: str, *, card: bool) -> tuple[float, float]:
    if len(phrase) != 24 or not phrase.startswith('SAK-') or set(phrase[4:]) - set('MO'):
        raise AssertionError(f'unexpected test phrase format: {phrase!r}')
    expected = min(_glyph_scores(image, phrase, card=card))
    # Check every one-character mutation of the run-specific phrase. Report
    # the hardest wrong phrase, not a conveniently easy negative control.
    altered = max(min(_glyph_scores(image, phrase[:index] + ('O' if char == 'M' else 'M') +
                                    phrase[index + 1:], card=card))
                  for index, char in enumerate(phrase) if index >= 4)
    minimum = .90
    margin = expected - altered
    if expected < minimum or margin < .12:
        raise AssertionError(f'private phrase glyphs do not match: '
                             f'expected={expected:.3f}, altered={altered:.3f}, margin={margin:.3f}')
    return expected, altered
