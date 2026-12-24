"""Palette « forêt » et typographie.

Construction de la palette :

- une seule famille de teinte (vert ~150°) pour les fonds et les textes :
  les neutres sont teintés de vert au lieu d'un gris neutre, ce qui donne
  une ambiance cohérente ;
- accent principal émeraude, dégradé vers le sarcelle (teintes analogues,
  ~20° d'écart, donc harmonieuses) ;
- teintes chaudes complémentaires (corail, ambre, or) réservées aux alertes et
  aux favoris : elles ressortent sur le vert sans le concurrencer ;
- profondeur par la luminosité : plus une surface est « haute », plus elle est
  claire ; les champs de saisie sont creusés (plus sombres que la carte).
"""

from __future__ import annotations

import tkinter as tk
import tkinter.font as tkfont
from datetime import datetime

from .paint import mix  # noqa: F401  (réexporté pour les composants)

# Fonds (du plus profond au plus haut)
BG_TOP = "#11261D"
BG_BOTTOM = "#09140F"
WELL = "#0B1712"
SURFACE = "#14261E"
SURFACE_HI = "#1A2F26"
SURFACE_TOP = "#213A2F"
LINE = "#253F33"
LINE_HI = "#31503F"

# Textes
TEXT = "#E6F0EA"
TEXT_2 = "#A2B8AB"
TEXT_3 = "#6C8578"

# Accent (analogues)
EMERALD = "#3FB27F"
EMERALD_HI = "#5BC994"
TEAL = "#2A9A86"
PINE = "#1E7A62"
MINT = "#BFF0D6"
ON_ACCENT = "#05180F"
SELECTION = "#1F5A44"

# Complémentaires chaudes
CORAL = "#E7826A"
AMBER = "#E3B25B"
GOLD = "#E9C46A"
LIME = "#9CCB63"

SHADOW = "#010805"

AVATAR_TONES = (
    ("#4FB88A", "#2B8C6C"),
    ("#3FA6A0", "#26807C"),
    ("#6AAE6A", "#43874B"),
    ("#4C9CB4", "#2D7690"),
    ("#8AAE5E", "#62883C"),
    ("#53A893", "#327F6C"),
    ("#7FB39A", "#558A72"),
    ("#5D9E7C", "#3A7658"),
)

_FAMILIES = {
    "text": ("Segoe UI Variable Text", "Segoe UI", "Helvetica", "Arial"),
    "text_semibold": ("Segoe UI Variable Text Semibold", "Segoe UI Semibold", "Segoe UI",
                      "Helvetica", "Arial"),
    "display": ("Segoe UI Variable Display Semib", "Segoe UI Semibold", "Segoe UI",
                "Helvetica", "Arial"),
    "mono": ("Cascadia Mono", "Consolas", "Courier New"),
}

FONT_SPECS = {
    "body": ("text", 10),
    "body_sm": ("text", 9),
    "caption": ("text", 8),
    "label": ("text_semibold", 9),
    "button": ("text_semibold", 10),
    "button_sm": ("text_semibold", 9),
    "h3": ("text_semibold", 11),
    "h2": ("display", 13),
    "title": ("display", 17),
    "brand": ("display", 14),
    "hero": ("display", 24),
    "stat": ("display", 20),
    "mono": ("mono", 10),
    "mono_lg": ("mono", 15),
    "code": ("mono", 19),
    "avatar": ("text_semibold", 10),
}

_font_cache: dict[tuple[int, str], tkfont.Font] = {}
_family_cache: dict[tuple[int, str], str] = {}


def family(widget: tk.Misc, kind: str) -> str:
    key = (id(widget.tk), kind)
    if key not in _family_cache:
        available = set(tkfont.families(widget))
        _family_cache[key] = next(
            (name for name in _FAMILIES[kind] if name in available),
            "TkFixedFont" if kind == "mono" else "TkDefaultFont",
        )
    return _family_cache[key]


def font(widget: tk.Misc, key: str) -> tkfont.Font:
    """Police nommée partagée (créée une fois par interpréteur Tk)."""
    cache_key = (id(widget.tk), key)
    cached = _font_cache.get(cache_key)
    if cached is not None:
        try:
            cached.actual()
            return cached
        except tk.TclError:
            pass
    kind, size = FONT_SPECS[key]
    created = tkfont.Font(root=widget, family=family(widget, kind), size=size)
    _font_cache[cache_key] = created
    return created


def strength_color(bits: float) -> str:
    if bits < 45:
        return CORAL
    if bits < 65:
        return AMBER
    if bits < 85:
        return LIME
    return EMERALD_HI


def score_color(score: int) -> str:
    if score >= 90:
        return EMERALD_HI
    if score >= 75:
        return LIME
    if score >= 50:
        return AMBER
    return CORAL


def format_timestamp(value: str) -> str:
    """Horodatage ISO 8601 → « 24/12/2026 19:41 » en heure locale."""
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return value or "—"
    try:
        parsed = parsed.astimezone()
    except (OverflowError, OSError, ValueError):
        pass
    return parsed.strftime("%d/%m/%Y %H:%M")


def format_date(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value).astimezone()
    except (TypeError, ValueError, OverflowError, OSError):
        return value or "—"
    return parsed.strftime("%d/%m/%Y")
