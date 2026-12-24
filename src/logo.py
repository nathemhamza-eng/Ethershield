"""Logo Hide & Keep : une tuile arrondie verte, percée d'un trou de serrure
dont la tête est une feuille (« keep » : protéger et faire grandir).

Le dessin est vectoriel (formes analytiques) et rastérisé avec sur-échantillonnage
en pur Python, puis encodé en PNG : il sert d'image dans l'interface et d'icône.
"""

from __future__ import annotations

import base64
import math
from pathlib import Path

from .ui.paint import encode_png

TILE_LIGHT = (0x6B, 0xD3, 0x9C)  # haut-gauche (émeraude clair)
TILE_DARK = (0x1C, 0x7E, 0x6E)  # bas-droite (sarcelle profond)
CUT_TOP = (0x0D, 0x22, 0x1A)
CUT_BOTTOM = (0x07, 0x14, 0x0F)

_PNG_CACHE: dict[tuple[int, int], bytes] = {}

# Feuille : intersection de deux disques (vesica), inclinée de 25°.
_LEAF_ANGLE = math.radians(38)
_LEAF_CENTER = (0.5, 0.37)
_LEAF_HALF_LENGTH = 0.205
_LEAF_HALF_WIDTH = 0.125
_LEAF_R = (_LEAF_HALF_LENGTH**2 / _LEAF_HALF_WIDTH + _LEAF_HALF_WIDTH) / 2
_LEAF_D = _LEAF_R - _LEAF_HALF_WIDTH
_AXIS = (math.sin(_LEAF_ANGLE), -math.cos(_LEAF_ANGLE))


def _tile_sdf(x: float, y: float) -> float:
    """Distance signée à la tuile (carré arrondi, coordonnées 0..1)."""
    half, radius = 0.455, 0.235
    qx = abs(x - 0.5) - (half - radius)
    qy = abs(y - 0.5) - (half - radius)
    return math.hypot(max(qx, 0), max(qy, 0)) + min(max(qx, qy), 0) - radius


def _in_leaf(x: float, y: float) -> bool:
    dx, dy = x - _LEAF_CENTER[0], y - _LEAF_CENTER[1]
    u = dx * _AXIS[0] + dy * _AXIS[1]  # le long de la feuille
    v = dx * -_AXIS[1] + dy * _AXIS[0]  # en travers
    return (u * u + (v - _LEAF_D) ** 2 <= _LEAF_R**2) and (u * u + (v + _LEAF_D) ** 2 <= _LEAF_R**2)


def _in_vein(x: float, y: float) -> bool:
    dx, dy = x - _LEAF_CENTER[0], y - _LEAF_CENTER[1]
    u = dx * _AXIS[0] + dy * _AXIS[1]
    v = dx * -_AXIS[1] + dy * _AXIS[0]
    return abs(v) < 0.013 and -_LEAF_HALF_LENGTH * 0.05 < u < _LEAF_HALF_LENGTH * 0.62


def _in_stem(x: float, y: float) -> bool:
    top, bottom = 0.40, 0.78
    if not top <= y <= bottom:
        return False
    t = (y - top) / (bottom - top)
    half = 0.038 + (0.08 - 0.038) * t
    if y > bottom - 0.03:  # bas légèrement arrondi
        half -= (y - (bottom - 0.03)) * 0.6
    return abs(x - 0.5) <= half


def _sample(x: float, y: float) -> tuple[float, float, float, float]:
    if _tile_sdf(x, y) > 0:
        return 0.0, 0.0, 0.0, 0.0
    if (_in_leaf(x, y) and not _in_vein(x, y)) or _in_stem(x, y):
        t = min(1.0, max(0.0, (y - 0.15) / 0.65))
        color = tuple(a + (b - a) * t for a, b in zip(CUT_TOP, CUT_BOTTOM))
        return color[0], color[1], color[2], 1.0
    t = min(1.0, max(0.0, (x + y - 0.1) / 1.8))
    r, g, b = (a + (b - a) * t for a, b in zip(TILE_LIGHT, TILE_DARK))
    # Reflet doux en haut à gauche et liseré lumineux le long du bord supérieur.
    gloss = max(0.0, 1 - math.hypot(x - 0.3, y - 0.2) / 0.55) ** 2 * 0.22
    edge = max(0.0, 1 - (-_tile_sdf(x, y)) / 0.03) * max(0.0, 1 - y / 0.5) * 0.35
    k = min(1.0, gloss + edge)
    r, g, b = r + (255 - r) * k * 0.6, g + (255 - g) * k * 0.6, b + (245 - b) * k * 0.6
    # Ombre interne légère en bas pour donner du volume.
    shade = max(0.0, (y - 0.7) / 0.3) * 0.18
    return r * (1 - shade), g * (1 - shade), b * (1 - shade), 1.0


def render_rgba(size: int, supersample: int = 3) -> bytes:
    ss = supersample
    pixels = bytearray(size * size * 4)
    samples = ss * ss
    for py in range(size):
        for px in range(size):
            r = g = b = a = 0.0
            for sy in range(ss):
                y = (py * ss + sy + 0.5) / (size * ss)
                for sx in range(ss):
                    x = (px * ss + sx + 0.5) / (size * ss)
                    cr, cg, cb, ca = _sample(x, y)
                    r += cr * ca
                    g += cg * ca
                    b += cb * ca
                    a += ca
            i = (py * size + px) * 4
            if a:
                pixels[i] = round(r / a)
                pixels[i + 1] = round(g / a)
                pixels[i + 2] = round(b / a)
                pixels[i + 3] = round(255 * a / samples)
    return bytes(pixels)


ASSET_DIR = Path(__file__).resolve().parent / "assets"
ASSET_SIZES = (16, 18, 32, 34, 48, 64, 72, 128)


def render_png(size: int, supersample: int = 3) -> bytes:
    """Rend le logo (sans passer par les fichiers pré-calculés)."""
    return encode_png(render_rgba(size, supersample), size, size)


def logo_png(size: int, supersample: int = 3) -> bytes:
    """PNG du logo ; utilise les rendus pré-calculés de ``src/assets`` s'ils existent."""
    key = (size, supersample)
    if key not in _PNG_CACHE:
        asset = ASSET_DIR / f"logo-{size}.png"
        try:
            _PNG_CACHE[key] = asset.read_bytes()
        except OSError:
            _PNG_CACHE[key] = render_png(size, supersample)
    return _PNG_CACHE[key]


def build_assets() -> None:
    """Régénère les rendus pré-calculés (``python -m src.logo --assets``)."""
    ASSET_DIR.mkdir(exist_ok=True)
    for size in ASSET_SIZES:
        (ASSET_DIR / f"logo-{size}.png").write_bytes(render_png(size, supersample=4))


def logo_photo(master, size: int):
    """Retourne un ``tk.PhotoImage`` du logo (garder une référence !)."""
    import tkinter as tk

    return tk.PhotoImage(master=master, data=base64.b64encode(logo_png(size)))


def save_logo(path: str | Path, size: int = 256) -> None:
    Path(path).write_bytes(render_png(size, supersample=4))


if __name__ == "__main__":  # pragma: no cover
    import sys

    if sys.argv[1:2] == ["--assets"]:
        build_assets()
        print(f"Rendus écrits dans {ASSET_DIR}")
        raise SystemExit(0)
    target = sys.argv[1] if len(sys.argv) > 1 else "logo.png"
    save_logo(target, int(sys.argv[2]) if len(sys.argv) > 2 else 256)
    print(f"Logo écrit dans {target}")
