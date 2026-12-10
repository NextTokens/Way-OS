#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the disposable phrase from the actual trusted-screen glyphs."""
from functools import lru_cache

from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

# The fonts glyphs are compared in. DejaVu Sans, at the exact size given, is what the distributor's
# desktop layer of the instance suites renders. A walk of a built image adds that image's own UI
# font (use_font; the WayLinux image's GNOME default is Adwaita Sans, since the brand purges the
# distributor's settings). On such an image a surface draws in one or the other: GNOME's interface
# font (the login screen, terminal titles, menus) or the generic sans-serif, which is still DejaVu
# Sans (the Ask Bar's line), and the pixel size moved by a point from the distributor's look (the
# stack's Part 2 screenshots: the Ask Bar line fits DejaVu Sans at 13 px, the walk said 14). So once
# a font is added, every font is tried within SPREAD pixels of the given size, and the best fit is
# scored with the same rules (width within 3 px, height within 1 px, per-glyph agreement in
# assert_text). With DejaVu Sans alone the size stays exact, as before.
FONTS = ['DejaVuSans.ttf']
SPREAD = 2


def use_font(path) -> None:
    """Compare glyphs in this font too (the guest's own UI font), before DejaVu Sans."""
    if str(path) not in FONTS:
        FONTS.insert(0, str(path))


def _candidates(size: int) -> list[tuple[str, int]]:
    if FONTS == ['DejaVuSans.ttf']:
        return [('DejaVuSans.ttf', size)]
    return [(font, other) for font in FONTS for other in range(size - SPREAD, size + SPREAD + 1)]


@lru_cache(maxsize=4096)
def _font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


@lru_cache(maxsize=4096)
def _rendered(path: str, size: int, text: str) -> Image.Image:
    rendered = Image.new('L', (1500, 100))
    ImageDraw.Draw(rendered).text((0, 0), text, font=_font(path, size), fill=255)
    return rendered.crop(rendered.getbbox())


def text_score(image: Image.Image, text: str, region: tuple[int, int, int, int],
               size: int, threshold: int) -> float:
    """Compare foreground ink, including the line's width, at its GTK font."""
    ink = image.crop(region).convert('RGB').getchannel('R').point(
        lambda value: 255 if value > threshold else 0)
    bounds = ink.getbbox()
    if not bounds:
        return 0.0
    ink = ink.crop(bounds)
    return max(_line_score(ink, _rendered(font, other, text)) for font, other in _candidates(size))


def _best_font(image: Image.Image, text: str, region: tuple[int, int, int, int],
               size: int, threshold: int) -> tuple[str, int]:
    """The candidate font and size whose rendering of the line fits the screen best."""
    ink = image.crop(region).convert('RGB').getchannel('R').point(
        lambda value: 255 if value > threshold else 0)
    bounds = ink.getbbox()
    if not bounds:
        return 'DejaVuSans.ttf', size
    ink = ink.crop(bounds)
    return max(_candidates(size), key=lambda c: _line_score(ink, _rendered(c[0], c[1], text)))


def _line_score(ink: Image.Image, rendered: Image.Image) -> float:
    if abs(rendered.width - ink.width) > 3 or abs(rendered.height - ink.height) > 1:
        return 0.0
    rendered = rendered.resize(ink.size, Image.Resampling.BILINEAR).point(
        lambda value: 255 if value > 110 else 0)
    recall = _count(ImageChops.multiply(rendered, ink.filter(ImageFilter.MaxFilter(3)))) / max(1, _count(rendered))
    precision = _count(ImageChops.multiply(ink, rendered.filter(ImageFilter.MaxFilter(3)))) / max(1, _count(ink))
    return (recall + precision) / 2


def assert_text(image: Image.Image, text: str, region: tuple[int, int, int, int],
                size: int, threshold: int, minimum: float) -> float:
    actual = text_score(image, text, region, size, threshold)
    glyph = min(score for char, score in zip(text, _line_glyph_scores(image, text, region, size, threshold))
                if not char.isspace())
    if actual < minimum or glyph < .90:
        raise AssertionError(f'trusted screenshot does not show {text!r}: '
                             f'line score={actual:.3f}, glyph score={glyph:.3f}')
    return actual


def approval_label_visible(image: Image.Image, text: str) -> bool:
    """Read the actual button label at the walks' reference size (1280×800)."""
    # The button interior contains only its fill and glyphs. Existing images
    # have dark text on white or green. Current armed cards have white on green.
    ink = image.crop((675, 531, 1017, 566)).getchannel('G')
    background = ink.getpixel((0, 0))
    low, high = ink.getextrema()
    if background - low > high - background:
        ink = ImageChops.invert(ink)
    low, high = ink.getextrema()
    threshold = round(low + (high - low) * .6)
    try:
        assert_text(ink, text, (0, 0, *ink.size), 21, threshold, .95)
    except AssertionError:
        return False
    return True


def assert_text_in_band(image: Image.Image, text: str, top: int, bottom: int,
                        size: int, threshold: int = 180, minimum: float = .80) -> float:
    """Read one complete line without depending on its exact Pango baseline."""
    best = 0.0
    for y in range(top, bottom - size - 5):
        region = (80, y, image.width - 80, y + size + 6)
        score = text_score(image, text, region, size, threshold)
        best = max(best, score)
        # Long 18 px advice lines can have a single shifted Pango glyph even
        # when their complete ink matches. Require near-exact line agreement.
        if size == 18:
            if score >= .995:
                return score
            continue
        if score >= minimum:
            try:
                return assert_text(image, text, region, size, threshold, minimum)
            except AssertionError:
                pass
    raise AssertionError(f'trusted screenshot does not show {text!r} in '
                         f'y={top}..{bottom}: best line score={best:.3f}')


def _count(ink: Image.Image) -> int:
    return ink.histogram()[255]


def _line_glyph_scores(image: Image.Image, line: str, region: tuple[int, int, int, int],
                       size: int, threshold: int) -> list[float]:
    ink = image.crop(region).convert('RGB').getchannel('R').point(
        lambda value: 255 if value > threshold else 0)
    bounds = ink.getbbox()
    if not bounds:
        return [0.0] * len(line)
    ink = ink.crop(bounds)
    path, size = _best_font(image, line, region, size, threshold)
    font = _font(path, size)
    rendered = _rendered(path, size, line)
    if abs(rendered.width - ink.width) > 3 or abs(rendered.height - ink.height) > 1:
        return [0.0] * len(line)
    # Pango and Pillow differ by a few pixels in accumulated advances. Compare
    # each glyph locally, allowing four pixels of horizontal placement and one
    # pixel of antialiasing tolerance.
    rendered = rendered.resize(ink.size, Image.Resampling.BILINEAR).point(
        lambda value: 255 if value > 110 else 0)
    scale = ink.width / font.getlength(line)
    scores = []
    for index in range(len(line)):
        left = round(font.getlength(line[:index]) * scale) - 1
        right = round(font.getlength(line[:index + 1]) * scale) + 1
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


def _glyph_scores(image: Image.Image, phrase: str, *, card: bool) -> list[float]:
    # GTK uses DejaVu Sans at 30 px on the SAK screen and 21 px on the card.
    # These regions exclude every other white label.
    region = (280, 45, 1000, 86) if card else (180, 375, 1100, 430)
    threshold = 130 if card else 180
    prefix = 'Your private phrase: '
    return _line_glyph_scores(image, prefix + phrase, region, 21 if card else 30,
                              threshold)[len(prefix):]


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
