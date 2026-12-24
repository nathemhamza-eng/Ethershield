"""Moteur de rendu : dégradés, formes arrondies anticrénelées, ombres douces.

Tkinter ne sait dessiner ni dégradés, ni coins arrondis lissés, ni ombres.
Ce module rastérise ces formes en pur Python (champ de distance signée →
anticrénelage analytique) puis encode des PNG RGBA. Pour rester rapide quelle
que soit la taille, une forme est rendue une seule fois en petit « gabarit »,
puis étirée par Tk (copies avec pavage, en C) :

- ``hbar`` : découpe en 3 (bords gauche/droit + colonne centrale répétée),
  pour les boutons, champs et barres (hauteur fixe, dégradé vertical conservé) ;
- ``panel`` : découpe en 9, pour les cartes de taille quelconque.
"""

from __future__ import annotations

import base64
import dataclasses
import math
import struct
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

import tkinter as tk

RGB = tuple[float, float, float]


# ------------------------------------------------------------------ couleurs


def hex_to_rgb(value: str) -> tuple[int, int, int]:
    value = value.lstrip("#")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)


def rgb_to_hex(rgb) -> str:
    return "#%02x%02x%02x" % tuple(max(0, min(255, round(c))) for c in rgb)


def mix(a: str, b: str, t: float) -> str:
    ca, cb = hex_to_rgb(a), hex_to_rgb(b)
    return rgb_to_hex(tuple(x + (y - x) * t for x, y in zip(ca, cb)))


def _lerp(a: RGB, b: RGB, t: float) -> RGB:
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t)


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return low if value < low else high if value > high else value


# ---------------------------------------------------------------------- PNG


def _chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data)) + kind + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def encode_png(rgba: bytes, width: int, height: int) -> bytes:
    """Encode des pixels RGBA 8 bits (non prémultipliés) en PNG."""
    stride = width * 4
    raw = bytearray()
    for row in range(height):
        raw.append(0)
        raw.extend(rgba[row * stride : (row + 1) * stride])
    header = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", header)
        + _chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + _chunk(b"IEND", b"")
    )


def photo(master: tk.Misc, rgba: bytes, width: int, height: int) -> tk.PhotoImage:
    return tk.PhotoImage(master=master, data=base64.b64encode(encode_png(rgba, width, height)))


# ------------------------------------------------------------------ formes


@dataclass(frozen=True)
class Shadow:
    offset: float = 0.0
    blur: float = 8.0
    alpha: float = 0.4
    color: str = "#010805"


@dataclass(frozen=True)
class Shape:
    """Description d'un rectangle arrondi et de son éclairage."""

    radius: float = 10.0
    fill: str | None = None
    fill_bottom: str | None = None
    fill_alpha: float = 1.0
    border: str | None = None
    border_alpha: float = 1.0
    border_width: float = 1.0
    highlight: float = 0.0  # liseré lumineux sur l'arête supérieure
    highlight_color: str = "#ffffff"
    inner_shadow: float = 0.0  # ombre interne en haut (surface creusée)
    bottom_rim: float = 0.0  # reflet sur l'arête inférieure (surface creusée)
    shadow: Shadow | None = None
    glow: Shadow | None = None
    pad: int = 0

    def but(self, **changes) -> "Shape":
        return dataclasses.replace(self, **changes)


def render_shape(shape: Shape, width: int, height: int) -> bytes:
    """Rastérise ``shape`` dans une image ``width`` x ``height`` (RGBA)."""
    pad = shape.pad
    x0, y0, x1, y1 = pad, pad, width - pad, height - pad
    radius = max(0.0, min(shape.radius, (x1 - x0) / 2, (y1 - y0) / 2))
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
    hx, hy = (x1 - x0) / 2 - radius, (y1 - y0) / 2 - radius
    body_height = max(1.0, y1 - y0)

    def sdf(px: float, py: float) -> float:
        qx = abs(px - cx) - hx
        qy = abs(py - cy) - hy
        ox = qx if qx > 0 else 0.0
        oy = qy if qy > 0 else 0.0
        inside = qx if qx > qy else qy
        return math.sqrt(ox * ox + oy * oy) + (inside if inside < 0 else 0.0) - radius

    fill_top = hex_to_rgb(shape.fill) if shape.fill else None
    fill_bottom = hex_to_rgb(shape.fill_bottom or shape.fill) if shape.fill else None
    border = hex_to_rgb(shape.border) if shape.border else None
    light = hex_to_rgb(shape.highlight_color)
    halos = []
    for halo in (shape.shadow, shape.glow):
        if halo is not None and halo.alpha > 0:
            sigma = max(0.5, halo.blur / 2.2)
            halos.append((halo, hex_to_rgb(halo.color), 2 * sigma * sigma, halo.blur * 1.8))
    rim_depth = max(radius, 3.0)
    bw = shape.border_width

    out = bytearray(width * height * 4)
    index = 0
    for y in range(height):
        py = y + 0.5
        row_fill = (
            _lerp(fill_top, fill_bottom, _clamp((py - y0) / body_height))
            if fill_top is not None else None
        )
        top_depth = py - y0
        inner = shape.inner_shadow * math.exp(-max(top_depth, 0) / 2.5) if shape.inner_shadow else 0.0
        top_light = _clamp(1 - top_depth / rim_depth) * shape.highlight if shape.highlight else 0.0
        bottom_light = (
            _clamp(1 - (y1 - py) / rim_depth) * shape.bottom_rim if shape.bottom_rim else 0.0
        )
        for x in range(width):
            px = x + 0.5
            d = sdf(px, py)
            # Halo (ombre portée, lueur) sous la forme, prémultiplié.
            hr = hg = hb = ha = 0.0
            for halo, color, two_sigma2, reach in halos:
                ds = sdf(px, py - halo.offset) if halo.offset else d
                if ds <= 0:
                    a = halo.alpha
                elif ds < reach:
                    a = halo.alpha * math.exp(-(ds * ds) / two_sigma2)
                else:
                    continue
                keep = 1 - a
                hr = color[0] * a + hr * keep
                hg = color[1] * a + hg * keep
                hb = color[2] * a + hb * keep
                ha = a + ha * keep

            coverage = 0.5 - d
            if coverage > 0 and (row_fill is not None or border is not None):
                coverage = 1.0 if coverage > 1 else coverage
                if row_fill is not None:
                    r, g, b = row_fill
                    if inner:
                        r, g, b = r * (1 - inner), g * (1 - inner), b * (1 - inner)
                    rim = _clamp(1 - abs(d + 0.9) / 0.9)
                    if top_light and rim:
                        k = top_light * rim
                        r, g, b = r + (light[0] - r) * k, g + (light[1] - g) * k, b + (light[2] - b) * k
                    if bottom_light and rim:
                        k = bottom_light * rim
                        r, g, b = r + (light[0] - r) * k, g + (light[1] - g) * k, b + (light[2] - b) * k
                    alpha = shape.fill_alpha
                else:
                    r = g = b = 0.0
                    alpha = 0.0
                if border is not None:
                    edge = _clamp(d + bw + 0.5)
                    if edge > 0:
                        k = edge * shape.border_alpha
                        if alpha > 0:
                            # Couleur de bord fondue sur le remplissage.
                            w = k / (alpha + k * (1 - alpha))
                            r, g, b = r + (border[0] - r) * w, g + (border[1] - g) * w, b + (border[2] - b) * w
                        else:
                            r, g, b = border
                        alpha = alpha + k * (1 - alpha)
                a = alpha * coverage
                keep = 1 - a
                fr = r * a + hr * keep
                fg = g * a + hg * keep
                fb = b * a + hb * keep
                fa = a + ha * keep
            else:
                fr, fg, fb, fa = hr, hg, hb, ha
            if fa > 0.002:
                out[index] = min(255, round(fr / fa))
                out[index + 1] = min(255, round(fg / fa))
                out[index + 2] = min(255, round(fb / fa))
                out[index + 3] = min(255, round(fa * 255))
            index += 4
    return bytes(out)


# ------------------------------------------------------------------ cache

_CACHE: "OrderedDict[tuple, tk.PhotoImage]" = OrderedDict()
_CACHE_LIMIT = 900


def cached(master: tk.Misc, key: tuple, factory: Callable[[], tk.PhotoImage]) -> tk.PhotoImage:
    """Mémorise une image par interpréteur Tk (les widgets gardent leur propre référence)."""
    full_key = (id(master.tk),) + key
    image = _CACHE.get(full_key)
    if image is not None:
        try:
            image.width()
            _CACHE.move_to_end(full_key)
            return image
        except tk.TclError:
            pass
    image = factory()
    _CACHE[full_key] = image
    while len(_CACHE) > _CACHE_LIMIT:
        _CACHE.popitem(last=False)
    return image


def shape_image(master: tk.Misc, shape: Shape, width: int, height: int) -> tk.PhotoImage:
    width, height = max(1, int(width)), max(1, int(height))
    return cached(
        master, ("shape", shape, width, height),
        lambda: photo(master, render_shape(shape, width, height), width, height),
    )


def _copy(dst: tk.PhotoImage, src: tk.PhotoImage, src_box, dst_box) -> None:
    dst.tk.call(
        dst, "copy", src, "-from", *src_box, "-to", *dst_box, "-compositingrule", "set"
    )


def _cap(shape: Shape) -> int:
    return int(math.ceil(shape.pad + shape.radius + 2))


def hbar(master: tk.Misc, shape: Shape, width: int, height: int) -> tk.PhotoImage:
    """Forme étirée horizontalement (gabarit découpé en 3)."""
    width, height = max(1, int(width)), max(1, int(height))
    cap = _cap(shape)
    template_width = 2 * cap + 1
    if width <= template_width:
        return shape_image(master, shape, width, height)

    def build() -> tk.PhotoImage:
        template = shape_image(master, shape, template_width, height)
        image = tk.PhotoImage(master=master, width=width, height=height)
        _copy(image, template, (0, 0, cap, height), (0, 0, cap, height))
        _copy(image, template, (cap, 0, cap + 1, height), (cap, 0, width - cap, height))
        _copy(image, template, (cap + 1, 0, template_width, height), (width - cap, 0, width, height))
        return image

    return cached(master, ("hbar", shape, width, height), build)


def panel(master: tk.Misc, shape: Shape, width: int, height: int) -> tk.PhotoImage:
    """Forme de taille quelconque (gabarit découpé en 9, remplissage uni)."""
    width, height = max(1, int(width)), max(1, int(height))
    cap = _cap(shape) + int(math.ceil(shape.shadow.offset if shape.shadow else 0))
    size = 2 * cap + 1
    if width <= size or height <= size:
        return shape_image(master, shape, width, height)

    def build() -> tk.PhotoImage:
        template = shape_image(master, shape, size, size)
        image = tk.PhotoImage(master=master, width=width, height=height)
        columns = ((0, cap, 0, cap), (cap, cap + 1, cap, width - cap), (cap + 1, size, width - cap, width))
        rows = ((0, cap, 0, cap), (cap, cap + 1, cap, height - cap), (cap + 1, size, height - cap, height))
        for sx0, sx1, dx0, dx1 in columns:
            for sy0, sy1, dy0, dy1 in rows:
                _copy(image, template, (sx0, sy0, sx1, sy1), (dx0, dy0, dx1, dy1))
        return image

    return cached(master, ("panel", shape, width, height), build)


# ---------------------------------------------------------------- dégradés


def gradient_strip(height: int, stops: tuple[tuple[float, str], ...], width: int = 4) -> bytes:
    """Bande verticale RGBA ; ``stops`` = ((position_en_pixels, couleur), ...).

    Un léger tramage ordonné par colonne limite l'effet d'escalier des dégradés
    sombres sur 8 bits.
    """
    colors = [(pos, hex_to_rgb(color)) for pos, color in stops]
    dither = (-0.375, 0.125, -0.125, 0.375)
    out = bytearray(width * height * 4)
    for y in range(height):
        py = y + 0.5
        color = colors[-1][1]
        for (p0, c0), (p1, c1) in zip(colors, colors[1:]):
            if py <= p1:
                t = 0.0 if p1 <= p0 else _clamp((py - p0) / (p1 - p0))
                t = t * t * (3 - 2 * t)
                color = _lerp(c0, c1, t)
                break
        else:
            if py < colors[0][0]:
                color = colors[0][1]
        for x in range(width):
            offset = dither[(x + y * 2) % 4]
            i = (y * width + x) * 4
            out[i] = max(0, min(255, round(color[0] + offset)))
            out[i + 1] = max(0, min(255, round(color[1] + offset)))
            out[i + 2] = max(0, min(255, round(color[2] + offset)))
            out[i + 3] = 255
    return bytes(out)


def vgradient(master: tk.Misc, width: int, height: int, stops: tuple[tuple[float, str], ...]) -> tk.PhotoImage:
    width, height = max(1, int(width)), max(1, int(height))

    def build() -> tk.PhotoImage:
        strip = cached(
            master, ("strip", height, stops),
            lambda: photo(master, gradient_strip(height, stops), 4, height),
        )
        image = tk.PhotoImage(master=master, width=width, height=height)
        _copy(image, strip, (0, 0, 4, height), (0, 0, width, height))
        return image

    return cached(master, ("vgrad", width, height, stops), build)


def radial_glow(master: tk.Misc, size: int, color: str, alpha: float) -> tk.PhotoImage:
    """Halo radial doux (rendu à demi-résolution puis agrandi)."""
    half = max(2, size // 2)

    def build() -> tk.PhotoImage:
        rgb = hex_to_rgb(color)
        out = bytearray(half * half * 4)
        center = half / 2
        for y in range(half):
            for x in range(half):
                dist = math.hypot(x + 0.5 - center, y + 0.5 - center) / center
                a = alpha * math.exp(-3.2 * dist * dist) * _clamp(1.15 - dist)
                i = (y * half + x) * 4
                out[i : i + 4] = bytes((rgb[0], rgb[1], rgb[2], max(0, min(255, round(a * 255)))))
        return photo(master, bytes(out), half, half).zoom(2)

    return cached(master, ("glow", size, color, alpha), build)


# ------------------------------------------------------------- pictogrammes


def circle(master: tk.Misc, diameter: int, top: str, bottom: str | None = None, *,
           highlight: float = 0.0, shadow: Shadow | None = None, pad: int = 0,
           border: str | None = None, border_alpha: float = 1.0) -> tk.PhotoImage:
    size = diameter + 2 * pad
    shape = Shape(
        radius=diameter / 2, fill=top, fill_bottom=bottom or top, highlight=highlight,
        shadow=shadow, pad=pad, border=border, border_alpha=border_alpha,
    )
    return shape_image(master, shape, size, size)


def _polygon_inside(polygon: list[tuple[float, float]], x: float, y: float) -> bool:
    inside = False
    j = len(polygon) - 1
    for i, (xi, yi) in enumerate(polygon):
        xj, yj = polygon[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


def star(master: tk.Misc, size: int, color: str) -> tk.PhotoImage:
    """Étoile à 5 branches anticrénelée (sur-échantillonnage 4x4)."""

    def build() -> tk.PhotoImage:
        rgb = hex_to_rgb(color)
        c = size / 2
        points = []
        for k in range(10):
            angle = -math.pi / 2 + k * math.pi / 5
            radius = c * (0.98 if k % 2 == 0 else 0.42)
            points.append((c + radius * math.cos(angle), c + 0.06 * size + radius * math.sin(angle)))
        out = bytearray(size * size * 4)
        for y in range(size):
            for x in range(size):
                hits = sum(
                    _polygon_inside(points, x + (sx + 0.5) / 4, y + (sy + 0.5) / 4)
                    for sx in range(4) for sy in range(4)
                )
                if hits:
                    i = (y * size + x) * 4
                    out[i : i + 4] = bytes((rgb[0], rgb[1], rgb[2], round(255 * hits / 16)))
        return photo(master, bytes(out), size, size)

    return cached(master, ("star", size, color), build)


def ring(master: tk.Misc, size: int, thickness: float, fraction: float, start: str,
         end: str, track: str) -> tk.PhotoImage:
    """Anneau de progression (dégradé le long de l'arc, extrémités arrondies)."""
    fraction = _clamp(round(fraction, 3))

    def build() -> tk.PhotoImage:
        c_start, c_end, c_track = hex_to_rgb(start), hex_to_rgb(end), hex_to_rgb(track)
        center = size / 2
        radius = center - thickness / 2 - 1
        half = thickness / 2
        sweep = fraction * 2 * math.pi
        cap_end = (center + radius * math.sin(sweep), center - radius * math.cos(sweep))
        cap_start = (center, center - radius)
        out = bytearray(size * size * 4)
        for y in range(size):
            for x in range(size):
                px, py = x + 0.5, y + 0.5
                dist = math.hypot(px - center, py - center)
                band = half + 0.5 - abs(dist - radius)
                angle = math.atan2(px - center, -(py - center)) % (2 * math.pi)
                in_arc = fraction > 0 and angle <= sweep
                cover_arc = 0.0
                if fraction > 0:
                    if in_arc:
                        cover_arc = _clamp(band)
                    for cap in (cap_start, cap_end):
                        cover_arc = max(cover_arc, _clamp(half + 0.5 - math.hypot(px - cap[0], py - cap[1])))
                cover_track = _clamp(band)
                if cover_arc <= 0 and cover_track <= 0:
                    continue
                t = angle / sweep if (in_arc and sweep > 0) else 1.0
                arc_color = _lerp(c_start, c_end, _clamp(t))
                alpha = cover_arc + cover_track * (1 - cover_arc)
                if alpha <= 0:
                    continue
                w = cover_arc / alpha
                color = _lerp(c_track, arc_color, w)
                i = (y * size + x) * 4
                out[i : i + 4] = bytes((round(color[0]), round(color[1]), round(color[2]), round(alpha * 255)))
        return photo(master, bytes(out), size, size)

    return cached(master, ("ring", size, thickness, fraction, start, end, track), build)
