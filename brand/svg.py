# SPDX-License-Identifier: GPL-3.0-or-later
"""Render the small SVG subset the brand drawings use, with Pillow, deterministically.

The brand's sources are SVG so any viewer and the desktop's own SVG loader show them; the
build renders the PNG sizes from the same files here, so no SVG tool is needed on the build
machine. Anything outside the subset is an error, never silently drawn differently.

Subset: <svg> with a viewBox; <g> with translate/scale transforms; <rect> (rx), <circle>,
<polyline>, <polygon>, <path> (M L H V A Z, absolute or relative); solid fills and strokes with
round caps and joins; fill/stroke/opacity attributes; one-level <linearGradient> in
objectBoundingBox units; <title>, <desc> and comments are ignored.
"""
import math
import re
import struct
import xml.etree.ElementTree as ET

from PIL import Image, ImageChops, ImageDraw, ImageMath

NS = '{http://www.w3.org/2000/svg}'
INHERITED = ('fill', 'stroke', 'stroke-width', 'stroke-linecap', 'stroke-linejoin',
             'fill-opacity', 'stroke-opacity')
SHAPES = ('rect', 'circle', 'polyline', 'polygon', 'path')
KNOWN = {
    'svg': {'viewBox', 'width', 'height'},
    'g': {'transform', *INHERITED},
    'rect': {'x', 'y', 'width', 'height', 'rx', 'ry', 'opacity', *INHERITED},
    'circle': {'cx', 'cy', 'r', 'opacity', *INHERITED},
    'polyline': {'points', 'opacity', *INHERITED},
    'polygon': {'points', 'opacity', *INHERITED},
    'path': {'d', 'opacity', *INHERITED},
}


class Unsupported(ValueError):
    """The drawing uses something outside the subset."""


def colour(text):
    match = re.fullmatch(r'#([0-9A-Fa-f]{6})', text.strip())
    if not match:
        raise Unsupported(f'colour {text!r} is not #RRGGBB')
    value = int(match[1], 16)
    return value >> 16, value >> 8 & 255, value & 255


def numbers(text):
    return [float(v) for v in re.findall(r'[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?', text)]


def arc_points(start, rx, ry, rotation, large, sweep, end, steps_per_turn=96):
    """Flatten an SVG elliptical arc (endpoint form, SVG 1.1 F.6.5)."""
    x1, y1 = start
    x2, y2 = end
    if rx == 0 or ry == 0 or start == end:
        return [end]
    phi = math.radians(rotation)
    cos, sin = math.cos(phi), math.sin(phi)
    dx, dy = (x1 - x2) / 2, (y1 - y2) / 2
    xp, yp = cos * dx + sin * dy, -sin * dx + cos * dy
    rx, ry = abs(rx), abs(ry)
    scale = xp * xp / (rx * rx) + yp * yp / (ry * ry)
    if scale > 1:
        rx, ry = rx * math.sqrt(scale), ry * math.sqrt(scale)
    num = rx * rx * ry * ry - rx * rx * yp * yp - ry * ry * xp * xp
    den = rx * rx * yp * yp + ry * ry * xp * xp
    root = math.sqrt(max(0.0, num / den)) * (-1 if large == sweep else 1)
    cxp, cyp = root * rx * yp / ry, -root * ry * xp / rx
    cx = cos * cxp - sin * cyp + (x1 + x2) / 2
    cy = sin * cxp + cos * cyp + (y1 + y2) / 2
    theta = math.atan2((yp - cyp) / ry, (xp - cxp) / rx)
    end_angle = math.atan2((-yp - cyp) / ry, (-xp - cxp) / rx)
    delta = end_angle - theta
    if sweep and delta < 0:
        delta += 2 * math.pi
    elif not sweep and delta > 0:
        delta -= 2 * math.pi
    steps = max(4, int(abs(delta) / (2 * math.pi) * steps_per_turn))
    points = []
    for i in range(1, steps + 1):
        a = theta + delta * i / steps
        x, y = rx * math.cos(a), ry * math.sin(a)
        points.append((cos * x - sin * y + cx, sin * x + cos * y + cy))
    points[-1] = end
    return points


def path_subpaths(d):
    """Subpaths of a path as (points, closed)."""
    tokens = re.findall(r'[MmLlHhVvAaZz]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?', d)
    if re.sub(r'[MmLlHhVvAaZz0-9eE.+\-,\s]', '', d):
        raise Unsupported(f'path command outside the subset in {d!r}')
    subpaths, current, pos, start, i, command = [], None, (0.0, 0.0), (0.0, 0.0), 0, None

    def take(n):
        nonlocal i
        values = [float(v) for v in tokens[i:i + n]]
        if len(values) != n or any(re.fullmatch(r'[A-Za-z]', t) for t in tokens[i:i + n]):
            raise Unsupported(f'short path command in {d!r}')
        i += n
        return values

    while i < len(tokens):
        if re.fullmatch(r'[A-Za-z]', tokens[i]):
            command = tokens[i]
            i += 1
        elif command is None:
            raise Unsupported(f'path without a command in {d!r}')
        rel = command.islower()
        kind = command.upper()
        base = pos if rel else (0.0, 0.0)
        if kind == 'M':
            x, y = take(2)
            pos = start = (base[0] + x, base[1] + y)
            current = [pos]
            subpaths.append([current, False])
            command = 'l' if rel else 'L'
        elif kind == 'Z':
            if current is None:
                raise Unsupported('Z before M')
            subpaths[-1][1] = True
            pos = start
        else:
            if current is None:
                raise Unsupported('drawing before M')
            if kind == 'L':
                x, y = take(2)
                pos = (base[0] + x, base[1] + y)
                current.append(pos)
            elif kind == 'H':
                x, = take(1)
                pos = ((pos[0] if rel else 0) + x, pos[1])
                current.append(pos)
            elif kind == 'V':
                y, = take(1)
                pos = (pos[0], (pos[1] if rel else 0) + y)
                current.append(pos)
            elif kind == 'A':
                rx, ry, rot, large, sweep, x, y = take(7)
                end = (base[0] + x, base[1] + y)
                current.extend(arc_points(pos, rx, ry, rot, int(large), int(sweep), end))
                pos = end
    return [(points, closed) for points, closed in subpaths]


def rounded_rect(x, y, w, h, rx, ry):
    if rx <= 0 and ry <= 0:
        return [(x, y), (x + w, y), (x + w, y + h), (x, y + h)]
    rx, ry = min(rx or ry, w / 2), min(ry or rx, h / 2)
    points = []
    for cx, cy, a0 in ((x + w - rx, y + ry, -90), (x + w - rx, y + h - ry, 0),
                       (x + rx, y + h - ry, 90), (x + rx, y + ry, 180)):
        for i in range(25):
            a = math.radians(a0 + 90 * i / 24)
            points.append((cx + rx * math.cos(a), cy + ry * math.sin(a)))
    return points


def circle(cx, cy, r, steps=192):
    return [(cx + r * math.cos(2 * math.pi * i / steps), cy + r * math.sin(2 * math.pi * i / steps))
            for i in range(steps)]


def parse_transform(text):
    """(scale x, scale y, translate x, translate y) of a translate/scale list."""
    sx, sy, tx, ty = 1.0, 1.0, 0.0, 0.0
    for name, args in re.findall(r'(\w+)\(([^)]*)\)', text or ''):
        values = numbers(args)
        if name == 'translate' and len(values) in (1, 2):
            tx += sx * values[0]
            ty += sy * (values[1] if len(values) == 2 else 0)
        elif name == 'scale' and len(values) in (1, 2):
            sx *= values[0]
            sy *= values[-1]
        else:
            raise Unsupported(f'transform {name}({args}) outside the subset')
    if re.sub(r'(\w+)\(([^)]*)\)|\s|,', '', text or ''):
        raise Unsupported(f'transform {text!r} outside the subset')
    return sx, sy, tx, ty


class Drawing:
    def __init__(self, text):
        self.root = ET.fromstring(text)
        if self.root.tag != NS + 'svg':
            raise Unsupported('not an SVG document')
        box = numbers(self.root.get('viewBox', ''))
        if len(box) != 4 or box[2] <= 0 or box[3] <= 0:
            raise Unsupported('the drawing needs a viewBox')
        self.box = box
        self.gradients = {}
        self.items = []
        self._walk(self.root, {}, (1.0, 1.0, 0.0, 0.0))

    def _walk(self, node, style, matrix):
        for child in node:
            if not isinstance(child.tag, str):
                continue
            tag = child.tag.removeprefix(NS)
            if tag in ('title', 'desc'):
                continue
            if tag == 'defs':
                for gradient in child:
                    self._gradient(gradient)
                continue
            unknown = set(child.attrib) - KNOWN.get(tag, set())
            if tag not in KNOWN or tag == 'svg' or unknown:
                raise Unsupported(f'<{tag}> {sorted(unknown)} outside the subset')
            inherited = dict(style)
            inherited.update({k: v for k, v in child.attrib.items() if k in INHERITED})
            if tag == 'g':
                sx, sy, tx, ty = parse_transform(child.get('transform'))
                msx, msy, mtx, mty = matrix
                self._walk(child, inherited, (msx * sx, msy * sy, mtx + msx * tx, mty + msy * ty))
                continue
            self.items.append((tag, dict(child.attrib), inherited, matrix))

    def _gradient(self, node):
        tag = node.tag.removeprefix(NS)
        if tag != 'linearGradient' or set(node.attrib) - {'id', 'x1', 'y1', 'x2', 'y2'}:
            raise Unsupported(f'<{tag}> outside the subset')
        stops = []
        for stop in node:
            if stop.tag.removeprefix(NS) != 'stop' or set(stop.attrib) - {'offset', 'stop-color'}:
                raise Unsupported('gradient stop outside the subset')
            stops.append((float(stop.get('offset')), colour(stop.get('stop-color'))))
        if len(stops) < 2 or [o for o, _ in stops] != sorted(o for o, _ in stops):
            raise Unsupported('gradient stops out of order')
        axis = tuple(float(node.get(k, d)) for k, d in (('x1', 0), ('y1', 0), ('x2', 1), ('y2', 0)))
        self.gradients[node.get('id')] = (axis, stops)

    def geometry(self, tag, attrs):
        """(closed polygons, open polylines) of one shape in user units."""
        f = lambda key, default=0.0: float(attrs.get(key, default))
        if tag == 'rect':
            return [rounded_rect(f('x'), f('y'), f('width'), f('height'), f('rx'), f('ry'))], []
        if tag == 'circle':
            return [circle(f('cx'), f('cy'), f('r'))], []
        if tag in ('polyline', 'polygon'):
            values = numbers(attrs['points'])
            points = list(zip(values[::2], values[1::2]))
            return ([points], []) if tag == 'polygon' else ([], [points])
        polygons, lines = [], []
        for points, closed in path_subpaths(attrs['d']):
            (polygons if closed else lines).append(points)
        return polygons, lines


def _mask(size, k, polygons, strokes, width):
    big = Image.new('L', (size[0] * k, size[1] * k), 0)
    draw = ImageDraw.Draw(big)
    for polygon in polygons:
        if len(polygon) >= 3:
            draw.polygon([(x * k, y * k) for x, y in polygon], fill=255)
    if strokes:
        half = width * k / 2
        for line in strokes:
            scaled = [(x * k, y * k) for x, y in line]
            for (x0, y0), (x1, y1) in zip(scaled, scaled[1:]):
                length = math.hypot(x1 - x0, y1 - y0)
                if length:
                    nx, ny = -(y1 - y0) / length * half, (x1 - x0) / length * half
                    draw.polygon([(x0 + nx, y0 + ny), (x1 + nx, y1 + ny),
                                  (x1 - nx, y1 - ny), (x0 - nx, y0 - ny)], fill=255)
            for x, y in scaled:
                draw.ellipse((x - half, y - half, x + half, y + half), fill=255)
    return big.reduce(k) if k > 1 else big


def _gradient_paint(size, bbox, gradient):
    (x1, y1, x2, y2), stops = gradient
    bx, by, bw, bh = bbox
    dx, dy = x2 - x1, y2 - y1
    norm = dx * dx + dy * dy
    # t = ((u - x1) dx + (v - y1) dy) / |d|^2 with u, v the pixel centre in bounding-box units.
    a, b = dx / norm / bw, dy / norm / bh
    c = ((0.5 - bx) / bw - x1) * dx / norm + ((0.5 - by) / bh - y1) * dy / norm
    w, h = size
    xs = Image.frombytes('F', (w, 1), struct.pack(f'<{w}f', *range(w)))
    ys = Image.frombytes('F', (1, h), struct.pack(f'<{h}f', *range(h)))
    xs, ys = xs.resize((w, h), Image.Resampling.NEAREST), ys.resize((w, h), Image.Resampling.NEAREST)
    t = ImageMath.lambda_eval(lambda e: e['convert'](e['min'](e['max'](
        (e['X'] * a + e['Y'] * b + c) * 1023.0, 0.0), 1023.0), 'I'), X=xs, Y=ys)
    # 1024 steps along the axis, mapped through a table per channel: no banding beyond 8 bits.
    table = []
    for i in range(1024):
        pos = i / 1023
        for (o0, c0), (o1, c1) in zip(stops, stops[1:]):
            if pos <= o1 or (o1, c1) == stops[-1]:
                s = 0.0 if o1 == o0 else min(1.0, max(0.0, (pos - o0) / (o1 - o0)))
                table.append(tuple(round(c0[j] + (c1[j] - c0[j]) * s) for j in range(3)))
                break
    # Mode I to L through a table: Pillow's point() takes 65536 entries for that conversion.
    channels = [t.point([table[min(i, 1023)][j] for i in range(65536)], 'L') for j in range(3)]
    return Image.merge('RGB', channels)


def render(text, width, height, fit='stretch'):
    """An RGBA image of the drawing at width x height.

    fit 'stretch' maps the viewBox onto the image; 'zoom' covers the image keeping the aspect
    and centring the overflow (GNOME's wallpaper option of that name).
    """
    drawing = Drawing(text)
    vx, vy, vw, vh = drawing.box
    if fit == 'zoom':
        s = max(width / vw, height / vh)
        sx = sy = s
        ox, oy = (width - vw * s) / 2 - vx * s, (height - vh * s) / 2 - vy * s
    elif fit == 'stretch':
        sx, sy = width / vw, height / vh
        ox, oy = -vx * sx, -vy * sy
    else:
        raise ValueError(fit)
    k = 8 if max(width, height) <= 256 else 4 if max(width, height) <= 1024 else 2
    out = Image.new('RGBA', (width, height), (0, 0, 0, 0))
    for tag, attrs, style, (msx, msy, mtx, mty) in drawing.items:
        polygons, lines = drawing.geometry(tag, attrs)
        place = lambda pts: [((mtx + msx * x) * sx + ox, (mty + msy * y) * sy + oy) for x, y in pts]
        polygons, lines = [place(p) for p in polygons], [place(p) for p in lines]
        opacity = float(attrs.get('opacity', 1))
        fill, stroke = style.get('fill', '#000000'), style.get('stroke', 'none')
        if fill != 'none' and polygons:
            paint_alpha = opacity * float(style.get('fill-opacity', 1))
            mask = _mask((width, height), k, polygons, [], 0)
            out = _paint(out, mask, fill, paint_alpha, polygons, drawing)
        elif fill != 'none' and lines and tag == 'path':
            raise Unsupported('filled open path')
        if stroke != 'none':
            for key, wanted in (('stroke-linecap', 'round'), ('stroke-linejoin', 'round')):
                if style.get(key) != wanted:
                    raise Unsupported(f'{key} must be {wanted}')
            width_px = float(style.get('stroke-width', 1)) * abs(msx) * sx
            if abs(msx * sx - msy * sy) > 1e-6 * abs(msx * sx):
                raise Unsupported('strokes under a non-uniform scale')
            paths = lines + [p + p[:1] for p in polygons]
            mask = _mask((width, height), k, [], paths, width_px)
            out = _paint(out, mask, stroke, opacity * float(style.get('stroke-opacity', 1)), paths, drawing)
    return out


def _paint(out, mask, paint, alpha, shapes, drawing):
    size = out.size
    if alpha < 1:
        mask = mask.point(lambda v: round(v * alpha))
    match = re.fullmatch(r'url\(#([\w-]+)\)', paint)
    if match:
        xs = [x for shape in shapes for x, _ in shape]
        ys = [y for shape in shapes for _, y in shape]
        bbox = (min(xs), min(ys), max(xs) - min(xs), max(ys) - min(ys))
        layer = _gradient_paint(size, bbox, drawing.gradients[match[1]]).convert('RGBA')
    else:
        layer = Image.new('RGBA', size, colour(paint) + (255,))
    layer.putalpha(mask)
    return Image.alpha_composite(out, layer)


def flatten(image, ground):
    """The RGBA image over a solid ground, as RGB."""
    base = Image.new('RGBA', image.size, ground + (255,))
    return Image.alpha_composite(base, image).convert('RGB')


def differs(a, b, tolerance):
    """The share of pixels whose channels differ by more than the tolerance."""
    diff = ImageChops.difference(a.convert('RGB'), b.convert('RGB'))
    worst = ImageMath.lambda_eval(lambda e: e['max'](e['max'](e['r'], e['g']), e['b']),
                                  r=diff.getchannel(0), g=diff.getchannel(1), b=diff.getchannel(2))
    histogram = worst.convert('L').histogram()
    return sum(histogram[tolerance + 1:]) / (a.width * a.height)
