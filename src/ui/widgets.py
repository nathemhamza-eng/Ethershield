"""Composants dessinés : scène, cartes, boutons, champs, interrupteurs, listes.

Chaque composant est un ``tk.Canvas`` qui affiche des images produites par
:mod:`src.ui.paint` (dégradés, coins arrondis, ombres) et réagit au survol,
à l'appui, au focus clavier et à l'état désactivé.
"""

from __future__ import annotations

import tkinter as tk
from typing import Callable, Iterable

from . import palette as P
from .paint import Shadow, Shape, circle, hbar, panel, radial_glow, ring, star, vgradient

PAD = 6  # marge autour des contrôles, réservée à l'ombre et au halo de focus


def bg_of(widget: tk.Misc) -> str:
    try:
        return str(widget.cget("bg"))
    except tk.TclError:
        return P.SURFACE


def elide(text: str, font, max_width: int) -> str:
    """Tronque ``text`` avec « … » pour tenir dans ``max_width`` pixels."""
    if max_width <= 0:
        return ""
    if font.measure(text) <= max_width:
        return text
    low, high = 0, len(text)
    while low < high:
        middle = (low + high + 1) // 2
        if font.measure(text[:middle] + "…") <= max_width:
            low = middle
        else:
            high = middle - 1
    return text[:low].rstrip() + "…"


# ---------------------------------------------------------------- styles

CARD = Shape(
    radius=16, fill=P.SURFACE, border="#1E3529", border_alpha=1.0, highlight=0.08,
    highlight_color=P.MINT, shadow=Shadow(offset=8, blur=20, alpha=0.55, color=P.SHADOW), pad=36,
)
TILE = Shape(
    radius=12, fill=P.SURFACE_HI, border="#26423A", highlight=0.06,
    highlight_color=P.MINT, pad=2,
)
TILE_ACTIVE = TILE.but(border=P.EMERALD, border_alpha=0.7, fill=P.SURFACE_TOP)
WELL_PANEL = Shape(
    radius=10, fill=P.WELL, border=P.LINE, inner_shadow=0.35, bottom_rim=0.05,
    highlight_color=P.MINT, pad=PAD,
)

_FOCUS_GLOW = Shadow(offset=0, blur=5, alpha=0.34, color=P.EMERALD)


def _button_shapes(variant: str, radius: float, pad: int) -> dict[str, Shape]:
    lift = Shadow(offset=2, blur=4, alpha=0.45, color=P.SHADOW) if pad >= 4 else None
    if variant == "primary":
        normal = Shape(
            radius=radius, fill="#55C690", fill_bottom="#2C9B7E", border="#7BE0AE",
            border_alpha=0.28, highlight=0.42, highlight_color="#EFFFF6", shadow=lift, pad=pad,
        )
        return {
            "normal": normal,
            "hover": normal.but(fill="#63D29C", fill_bottom="#33A887",
                                shadow=lift and Shadow(2, 4.5, 0.55, P.SHADOW)),
            "pressed": normal.but(fill="#3EAA7B", fill_bottom="#278C73", highlight=0.12,
                                  shadow=lift and Shadow(1, 3, 0.4, P.SHADOW)),
            "disabled": Shape(radius=radius, fill=P.SURFACE_TOP, border=P.LINE, pad=pad),
        }
    if variant == "secondary":
        normal = Shape(
            radius=radius, fill="#233D32", fill_bottom="#1C3229", border="#305143",
            highlight=0.12, highlight_color=P.MINT,
            shadow=lift and Shadow(1, 4, 0.35, P.SHADOW), pad=pad,
        )
        return {
            "normal": normal,
            "hover": normal.but(fill="#294738", fill_bottom="#213A2F", border="#3A604F"),
            "pressed": normal.but(fill="#1C3229", fill_bottom="#1A2E25", highlight=0.0),
            "disabled": Shape(radius=radius, fill=P.SURFACE_HI, border=P.LINE, pad=pad),
        }
    if variant == "danger":
        normal = Shape(radius=radius, border=P.CORAL, border_alpha=0.45, pad=pad)
        return {
            "normal": normal,
            "hover": normal.but(fill=P.CORAL, fill_alpha=0.16, border_alpha=0.85),
            "pressed": normal.but(fill=P.CORAL, fill_alpha=0.26, border_alpha=0.9),
            "disabled": Shape(radius=radius, border=P.LINE, pad=pad),
        }
    if variant in ("chip", "chip_on"):
        if variant == "chip_on":
            normal = Shape(
                radius=radius, fill="#24453A", fill_bottom="#1D3A30", border=P.EMERALD,
                border_alpha=0.55, highlight=0.1, highlight_color=P.MINT, pad=pad,
            )
            hover = normal
        else:
            normal = Shape(radius=radius, border=P.LINE_HI, border_alpha=0.8, pad=pad)
            hover = normal.but(fill=P.SURFACE_HI, border_alpha=1.0)
        return {"normal": normal, "hover": hover, "pressed": hover, "disabled": normal}
    # ghost / inline / link : transparent au repos.
    base = Shape(radius=radius, pad=pad)
    return {
        "normal": base,
        "hover": base.but(fill="#1F362C", fill_alpha=0.95),
        "pressed": base.but(fill="#183028", fill_alpha=1.0),
        "disabled": base,
    }


_TEXT_COLORS = {
    "primary": (P.ON_ACCENT, P.ON_ACCENT, P.TEXT_3),
    "secondary": (P.TEXT, P.TEXT, P.TEXT_3),
    "danger": (P.CORAL, "#F29C87", "#5E6F66"),
    "ghost": (P.TEXT_2, P.TEXT, P.TEXT_3),
    "inline": (P.TEXT_2, P.TEXT, P.TEXT_3),
    "link": (P.EMERALD_HI, "#7CDDAE", P.TEXT_3),
    "chip": (P.TEXT_2, P.TEXT, P.TEXT_3),
    "chip_on": (P.TEXT, P.TEXT, P.TEXT_3),
}

_SIZES = {
    # padx, pady, rayon, police
    "md": (16, 8, 9, "button"),
    "sm": (11, 5, 7, "button_sm"),
    "xs": (8, 3, 6, "button_sm"),
}


# ----------------------------------------------------------------- scène


class Stage(tk.Canvas):
    """Fond en dégradé sur lequel sont posées des cartes ombrées.

    Les cartes sont des images (9 tranches) ; leur contenu est un ``tk.Frame``
    placé dans la carte. ``layout(largeur, hauteur)`` renvoie ``(x, y, l, h)``.
    """

    def __init__(self, parent: tk.Misc, *, header: int = 0, top: str = P.BG_TOP,
                 bottom: str = P.BG_BOTTOM, **kwargs) -> None:
        super().__init__(parent, bg=bottom, highlightthickness=0, bd=0, **kwargs)
        self.header = header
        self.top, self.bottom = top, bottom
        self._cards: list[tuple[Callable, Shape, int, int, int]] = []
        self._windows: list[tuple[Callable, int]] = []
        self._hooks: list[Callable[[int, int], None]] = []
        self._images: dict[int, tk.PhotoImage] = {}
        self._bg_id = self.create_image(0, 0, anchor="nw")
        tk.Canvas.bind(self, "<Configure>", lambda _e: self.relayout())

    def card(self, layout: Callable[[int, int], tuple[int, int, int, int]], *,
             inset: int = 22, style: Shape = CARD) -> tk.Frame:
        image_id = self.create_image(0, 0, anchor="nw")
        frame = tk.Frame(self, bg=style.fill or P.SURFACE)
        window_id = self.create_window(0, 0, anchor="nw", window=frame)
        self._cards.append((layout, style, inset, image_id, window_id))
        return frame

    def place_widget(self, widget: tk.Misc, layout: Callable[[int, int], tuple]) -> int:
        """``layout`` renvoie ``(x, y, ancre)`` ou ``(x, y, ancre, largeur, hauteur)``."""
        window_id = self.create_window(0, 0, window=widget)
        self._windows.append((layout, window_id))
        return window_id

    def on_layout(self, hook: Callable[[int, int], None]) -> None:
        self._hooks.append(hook)

    def settle(self) -> None:
        """Recalcule la mise en page une fois les contenus des cartes mesurés.

        La taille demandée d'une carte n'est connue qu'après le calcul de
        géométrie de Tk ; sans cette étape, une carte dont la hauteur dépend de
        son contenu peut être affichée écrasée (fenêtre déjà visible).
        """
        try:
            self.update_idletasks()
            self.relayout()
            self.after_idle(self.relayout)
        except tk.TclError:
            pass

    def keep(self, item_id: int, image: tk.PhotoImage) -> None:
        self._images[item_id] = image

    def relayout(self) -> None:
        width, height = self.winfo_width(), self.winfo_height()
        if width < 4 or height < 4:
            return
        stops = (
            (0.0, self.top), (float(self.header), self.top),
            (self.header + (height - self.header) * 0.55, P.mix(self.top, self.bottom, 0.72)),
            (float(height), self.bottom),
        )
        background = vgradient(self, width, height, stops)
        self.itemconfigure(self._bg_id, image=background)
        self.keep(self._bg_id, background)
        for layout, style, inset, image_id, window_id in self._cards:
            x, y, w, h = (int(v) for v in layout(width, height))
            image = panel(self, style, w + 2 * style.pad, h + 2 * style.pad)
            self.itemconfigure(image_id, image=image)
            self.keep(image_id, image)
            self.coords(image_id, x - style.pad, y - style.pad)
            self.coords(window_id, x + inset, y + inset)
            self.itemconfigure(window_id, width=max(1, w - 2 * inset), height=max(1, h - 2 * inset))
        for layout, window_id in self._windows:
            spec = layout(width, height)
            self.coords(window_id, spec[0], spec[1])
            self.itemconfigure(window_id, anchor=spec[2])
            if len(spec) == 5:
                self.itemconfigure(window_id, width=spec[3], height=spec[4])
        for hook in self._hooks:
            hook(width, height)

    def glow(self, size: int = 420, color: str = P.EMERALD, alpha: float = 0.16) -> int:
        image = radial_glow(self, size, color, alpha)
        item = self.create_image(0, 0, image=image)
        self.keep(item, image)
        self.tag_raise(item, self._bg_id)
        return item


# ---------------------------------------------------------------- boutons


class Button(tk.Canvas):
    """Bouton dessiné (dégradé, ombre, survol, appui, focus, désactivation).

    ``state()`` reproduit l'API ttk : ``state(["disabled"])``,
    ``state(["!disabled"])`` et ``state()`` → tuple des drapeaux.
    """

    def __init__(self, parent: tk.Misc, text: str = "", command: Callable | None = None, *,
                 variant: str = "secondary", size: str = "md", fill: bool = False,
                 min_width: int = 0, bg: str | None = None, pad: int = PAD,
                 takefocus: bool = True, icon: tk.PhotoImage | None = None) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0,
                         cursor="hand2", takefocus=1 if takefocus else 0)
        self._text = text
        self._command = command
        self._variant = variant
        self._size = size
        self._fill = fill
        self._min_width = min_width
        self._pad = pad
        self._icon = icon
        self._flags: set[str] = set()
        self._hover = self._pressed = self._focused = False
        padx, pady, radius, font_key = _SIZES[size]
        self._padx, self._pady, self._radius = padx, pady, radius
        self._font = P.font(self, font_key)
        self._image: tk.PhotoImage | None = None
        self._shapes = _button_shapes(variant, radius, pad)
        for sequence, handler in (
            ("<Enter>", self._on_enter), ("<Leave>", self._on_leave),
            ("<ButtonPress-1>", self._on_press), ("<ButtonRelease-1>", self._on_release),
            ("<FocusIn>", self._on_focus), ("<FocusOut>", self._on_blur),
            ("<KeyPress-space>", lambda _e: self.invoke()),
            ("<KeyPress-Return>", lambda _e: self.invoke()),
            ("<Configure>", lambda _e: self._draw()),
        ):
            tk.Canvas.bind(self, sequence, handler)
        self._apply_size()

    # API ttk-compatible -------------------------------------------------
    def state(self, spec: Iterable[str] | None = None):
        if spec is not None:
            for flag in spec:
                if flag.startswith("!"):
                    self._flags.discard(flag[1:])
                else:
                    self._flags.add(flag)
            tk.Canvas.configure(self, cursor="arrow" if "disabled" in self._flags else "hand2")
            self._draw()
        return tuple(sorted(self._flags))

    def instate(self, spec: Iterable[str]) -> bool:
        return all((f[1:] not in self._flags) if f.startswith("!") else (f in self._flags) for f in spec)

    def configure(self, cnf=None, **kwargs):
        changed = False
        if "text" in kwargs:
            self._text = kwargs.pop("text")
            changed = True
        if "command" in kwargs:
            self._command = kwargs.pop("command")
        if "variant" in kwargs:
            self._variant = kwargs.pop("variant")
            self._shapes = _button_shapes(self._variant, self._radius, self._pad)
            changed = True
        if changed:
            self._apply_size()
        if cnf or kwargs:
            return tk.Canvas.configure(self, cnf, **kwargs)
        return None

    config = configure

    def cget(self, key: str):
        if key == "text":
            return self._text
        return tk.Canvas.cget(self, key)

    def invoke(self):
        if "disabled" in self._flags or self._command is None:
            return None
        return self._command()

    # Rendu ----------------------------------------------------------------
    def natural_size(self) -> tuple[int, int]:
        icon_w = (self._icon.width() + (8 if self._text else 0)) if self._icon else 0
        width = self._font.measure(self._text) + icon_w + 2 * self._padx + 2 * self._pad
        height = self._font.metrics("linespace") + 2 * self._pady + 2 * self._pad
        return max(width, self._min_width), height

    def _apply_size(self) -> None:
        width, height = self.natural_size()
        tk.Canvas.configure(self, width=width, height=height)
        self._draw()

    def _state_name(self) -> str:
        if "disabled" in self._flags:
            return "disabled"
        if self._pressed and self._hover:
            return "pressed"
        if self._hover:
            return "hover"
        return "normal"

    def _draw(self) -> None:
        natural_w, height = self.natural_size()
        width = max(self.winfo_width(), natural_w) if self._fill else natural_w
        if self._fill and self.winfo_width() > 1:
            width = self.winfo_width()
        state = self._state_name()
        shape = self._shapes[state]
        if self._focused and state != "disabled" and self._pad >= 4:
            shape = shape.but(glow=_FOCUS_GLOW, border=shape.border or P.EMERALD,
                              border_alpha=max(shape.border_alpha, 0.6))
        self._image = hbar(self, shape, width, height)
        self.delete("all")
        self.create_image(0, 0, image=self._image, anchor="nw")
        normal, hover, disabled = _TEXT_COLORS.get(self._variant, _TEXT_COLORS["ghost"])
        color = disabled if state == "disabled" else hover if state in ("hover", "pressed") else normal
        shift = 1 if state == "pressed" else 0
        cx, cy = width / 2, height / 2 + shift
        if self._icon is not None:
            icon_w = self._icon.width()
            text_w = self._font.measure(self._text) if self._text else 0
            total = icon_w + (8 + text_w if self._text else 0)
            start = cx - total / 2
            self.create_image(start, cy, image=self._icon, anchor="w")
            if self._text:
                self.create_text(start + icon_w + 8, cy, text=self._text, fill=color,
                                 font=self._font, anchor="w")
        else:
            self.create_text(cx, cy, text=self._text, fill=color, font=self._font)

    def _on_enter(self, _event=None) -> None:
        self._hover = True
        self._draw()

    def _on_leave(self, _event=None) -> None:
        self._hover = False
        self._draw()

    def _on_press(self, _event=None) -> None:
        if "disabled" in self._flags:
            return
        self._pressed = True
        self._draw()

    def _on_release(self, _event=None) -> None:
        fire = self._pressed and self._hover
        self._pressed = False
        self._draw()
        if fire:
            self.invoke()

    def _on_focus(self, _event=None) -> None:
        self._focused = True
        self._draw()

    def _on_blur(self, _event=None) -> None:
        self._focused = False
        self._draw()


# ----------------------------------------------------------------- champs


class Field(tk.Canvas):
    """Champ de saisie creusé (ombre interne), halo vert au focus.

    ``actions`` : boutons intégrés à droite, ``[(texte, commande), ...]``.
    Les méthodes ``bind``/``focus_set``/``select_range`` visent l'``Entry``.
    """

    _SHAPES = {
        "normal": WELL_PANEL,
        "hover": WELL_PANEL.but(border=P.LINE_HI),
        "focus": WELL_PANEL.but(border=P.EMERALD, border_alpha=0.85, glow=_FOCUS_GLOW),
        "error": WELL_PANEL.but(border=P.CORAL, border_alpha=0.9,
                                glow=Shadow(0, 5, 0.24, P.CORAL)),
    }

    def __init__(self, parent: tk.Misc, variable: tk.StringVar | None = None, *,
                 show: str = "", mono: bool = False, width: int = 220, icon: str | None = None,
                 placeholder: str = "", actions: Iterable[tuple[str, Callable]] = (),
                 bg: str | None = None, readonly: bool = False) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0)
        self.variable = variable if variable is not None else tk.StringVar(master=self)
        self._font = P.font(self, "mono" if mono else "body")
        self._height = self._font.metrics("linespace") + 20 + 2 * PAD
        self._icon = icon
        self._hover = self._focused = self._error = False
        self._image: tk.PhotoImage | None = None
        tk.Canvas.configure(self, width=width, height=self._height)
        self.entry = tk.Entry(
            self, textvariable=self.variable, show=show, font=self._font, bg=P.WELL, fg=P.TEXT,
            insertbackground=P.EMERALD_HI, insertwidth=2, relief="flat", bd=0,
            highlightthickness=0, selectbackground=P.SELECTION, selectforeground=P.TEXT,
            readonlybackground=P.WELL, disabledbackground=P.WELL, disabledforeground=P.TEXT_3,
            state="readonly" if readonly else "normal",
        )
        self._bg_id = self.create_image(0, 0, anchor="nw")
        self._entry_id = self.create_window(0, 0, anchor="w", window=self.entry)
        self.actions: list[Button] = []
        self._action_ids: list[int] = []
        for text, command in actions:
            button = Button(self, text, command, variant="inline", size="xs", bg=P.WELL,
                            pad=0, takefocus=False)
            self.actions.append(button)
            self._action_ids.append(self.create_window(0, 0, anchor="e", window=button))
        self._placeholder_id = None
        if placeholder:
            self._placeholder_id = self.create_text(0, 0, text=placeholder, fill=P.TEXT_3,
                                                    font=self._font, anchor="w")
            self.variable.trace_add("write", lambda *_: self._update_placeholder())
        for widget in (self, self.entry):
            tk.Misc.bind(widget, "<Enter>", self._on_enter, add="+")
            tk.Misc.bind(widget, "<Leave>", self._on_leave, add="+")
        tk.Misc.bind(self.entry, "<FocusIn>", self._on_focus, add="+")
        tk.Misc.bind(self.entry, "<FocusOut>", self._on_blur, add="+")
        tk.Canvas.bind(self, "<Button-1>", lambda _e: self.entry.focus_set())
        tk.Canvas.bind(self, "<Configure>", lambda _e: self._layout())

    # API ---------------------------------------------------------------
    def bind(self, sequence=None, func=None, add=None):
        return self.entry.bind(sequence, func, add)

    def focus_set(self) -> None:
        self.entry.focus_set()

    focus = focus_set

    def select_range(self, start, end) -> None:
        self.entry.select_range(start, end)

    def icursor(self, index) -> None:
        self.entry.icursor(index)

    def get(self) -> str:
        return self.variable.get()

    def configure(self, cnf=None, **kwargs):
        for key in ("show", "state"):
            if key in kwargs:
                self.entry.configure(**{key: kwargs.pop(key)})
        if cnf or kwargs:
            return tk.Canvas.configure(self, cnf, **kwargs)
        return None

    config = configure

    def set_error(self, error: bool) -> None:
        self._error = error
        self._draw()

    # Rendu ----------------------------------------------------------------
    def _state(self) -> str:
        if self._error:
            return "error"
        if self._focused:
            return "focus"
        return "hover" if self._hover else "normal"

    def _draw(self) -> None:
        width = max(self.winfo_width(), 40)
        self._image = hbar(self, self._SHAPES[self._state()], width, self._height)
        self.itemconfigure(self._bg_id, image=self._image)
        self.delete("icon")
        if self._icon == "search":
            x, y = PAD + 18, self._height / 2 - 1
            color = P.EMERALD_HI if self._focused else P.TEXT_3
            self.create_oval(x - 6, y - 6, x + 4, y + 4, outline=color, width=2, tags="icon")
            self.create_line(x + 3, y + 3, x + 7, y + 7, fill=color, width=2, capstyle="round",
                             tags="icon")

    def _layout(self) -> None:
        width = self.winfo_width()
        left = PAD + (34 if self._icon else 14)
        right = width - PAD - 6
        for button, item in zip(reversed(self.actions), reversed(self._action_ids)):
            self.coords(item, right, self._height / 2)
            right -= button.natural_size()[0] + 2
        self.coords(self._entry_id, left, self._height / 2)
        self.itemconfigure(self._entry_id, width=max(10, right - left - 6))
        if self._placeholder_id is not None:
            self.coords(self._placeholder_id, left + 1, self._height / 2)
            self.tag_raise(self._placeholder_id)
            self._update_placeholder()
        self._draw()

    def _update_placeholder(self) -> None:
        if self._placeholder_id is None:
            return
        visible = not self.variable.get() and not self._focused
        if visible:
            self.itemconfigure(self._entry_id, state="hidden")
            self.itemconfigure(self._placeholder_id, state="normal")
        else:
            self.itemconfigure(self._entry_id, state="normal")
            self.itemconfigure(self._placeholder_id, state="hidden")

    def _on_enter(self, _event=None) -> None:
        self._hover = True
        self._draw()

    def _on_leave(self, _event=None) -> None:
        self._hover = False
        self._draw()

    def _on_focus(self, _event=None) -> None:
        self._focused = True
        self._error = False
        self._update_placeholder()
        self._draw()

    def _on_blur(self, _event=None) -> None:
        self._focused = False
        self._update_placeholder()
        self._draw()


class TextArea(tk.Canvas):
    """Zone de texte multiligne dans un puits arrondi."""

    def __init__(self, parent: tk.Misc, *, height_lines: int = 4, bg: str | None = None) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0)
        self._focused = False
        self._image: tk.PhotoImage | None = None
        body = P.font(self, "body")
        tk.Canvas.configure(self, width=200,
                            height=body.metrics("linespace") * height_lines + 24 + 2 * PAD)
        self.text = tk.Text(
            self, wrap="word", bg=P.WELL, fg=P.TEXT, insertbackground=P.EMERALD_HI,
            insertwidth=2, selectbackground=P.SELECTION, selectforeground=P.TEXT, relief="flat",
            bd=0, highlightthickness=0, font=body, padx=2, pady=2, height=height_lines,
        )
        self._bg_id = self.create_image(0, 0, anchor="nw")
        self._text_id = self.create_window(PAD + 12, PAD + 10, anchor="nw", window=self.text)
        tk.Misc.bind(self.text, "<FocusIn>", lambda _e: self._set_focus(True), add="+")
        tk.Misc.bind(self.text, "<FocusOut>", lambda _e: self._set_focus(False), add="+")
        tk.Canvas.bind(self, "<Configure>", lambda _e: self._layout())
        tk.Canvas.bind(self, "<Button-1>", lambda _e: self.text.focus_set())

    def _set_focus(self, focused: bool) -> None:
        self._focused = focused
        self._layout()

    def _layout(self) -> None:
        width, height = self.winfo_width(), self.winfo_height()
        if width < 20 or height < 20:
            return
        shape = Field._SHAPES["focus" if self._focused else "normal"]
        self._image = panel(self, shape, width, height)
        self.itemconfigure(self._bg_id, image=self._image)
        self.itemconfigure(self._text_id, width=width - 2 * PAD - 24, height=height - 2 * PAD - 20)


# ------------------------------------------------------------ interrupteurs


class Toggle(tk.Canvas):
    """Interrupteur à glissière animé, lié à une ``BooleanVar``."""

    TRACK_W, TRACK_H, KNOB = 36, 20, 16

    def __init__(self, parent: tk.Misc, variable: tk.BooleanVar | None = None, text: str = "", *,
                 command: Callable | None = None, bg: str | None = None,
                 color: str = P.EMERALD) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0,
                         cursor="hand2", takefocus=1)
        self.variable = variable if variable is not None else tk.BooleanVar(master=self, value=False)
        self._command = command
        self._text = text
        self._font = P.font(self, "body")
        self._focused = False
        self._pos = 1.0 if self.variable.get() else 0.0
        self._job: str | None = None
        self._images: list[tk.PhotoImage] = []
        on_top = "#63D29C" if color == P.EMERALD else P.mix(color, "#ffffff", 0.15)
        on_bottom = "#2C9B7E" if color == P.EMERALD else P.mix(color, "#000000", 0.25)
        self._track_on = Shape(radius=10, fill=on_top, fill_bottom=on_bottom, border=on_top,
                               border_alpha=0.35, highlight=0.25, highlight_color="#F0FFF7", pad=3)
        self._track_off = Shape(radius=10, fill="#1B3027", fill_bottom="#172A22", border=P.LINE_HI,
                                inner_shadow=0.3, pad=3)
        text_w = self._font.measure(text) + 10 if text else 0
        self._height = max(self.TRACK_H + 6, self._font.metrics("linespace") + 4)
        tk.Canvas.configure(self, width=self.TRACK_W + 6 + text_w, height=self._height)
        self.variable.trace_add("write", lambda *_: self._sync())
        for sequence, handler in (
            ("<Button-1>", lambda _e: self.toggle()),
            ("<KeyPress-space>", lambda _e: self.toggle()),
            ("<FocusIn>", lambda _e: self._set_focus(True)),
            ("<FocusOut>", lambda _e: self._set_focus(False)),
        ):
            tk.Canvas.bind(self, sequence, handler)
        self._draw()

    def toggle(self) -> None:
        self.variable.set(not self.variable.get())
        if self._command is not None:
            self._command()

    invoke = toggle

    def _set_focus(self, focused: bool) -> None:
        self._focused = focused
        self._draw()

    def _sync(self) -> None:
        target = 1.0 if self.variable.get() else 0.0
        if self._job is not None or not self.winfo_ismapped():
            self._pos = target
            self._draw()
            return
        self._animate(target, 0)

    def _animate(self, target: float, step: int) -> None:
        steps = 8
        start = self._pos if step == 0 else getattr(self, "_anim_start", self._pos)
        if step == 0:
            self._anim_start = start
        t = (step + 1) / steps
        eased = 1 - (1 - t) ** 3
        self._pos = start + (target - start) * eased
        self._draw()
        if step + 1 < steps:
            self._job = self.after(14, lambda: self._animate(target, step + 1))
        else:
            self._job = None
            self._pos = target
            self._draw()

    def _draw(self) -> None:
        self.delete("all")
        self._images = []
        y = self._height / 2
        track_shape = self._track_on if self._pos >= 0.5 else self._track_off
        if self._focused:
            track_shape = track_shape.but(border=P.EMERALD_HI, border_alpha=0.9)
        track = hbar(self, track_shape, self.TRACK_W + 6, self.TRACK_H + 6)
        knob = circle(self, self.KNOB, "#F6FCF8", "#CFE2D7", highlight=0.4,
                      shadow=Shadow(1, 3, 0.5, P.SHADOW), pad=3)
        self._images += [track, knob]
        self.create_image(0, y, image=track, anchor="w")
        x0 = 3 + 2 + self.KNOB / 2
        x1 = 3 + self.TRACK_W - 2 - self.KNOB / 2
        self.create_image(x0 + (x1 - x0) * self._pos, y, image=knob)
        if self._text:
            self.create_text(self.TRACK_W + 16, y, text=self._text, anchor="w", font=self._font,
                             fill=P.TEXT if self.variable.get() else P.TEXT_2)


class Slider(tk.Canvas):
    """Curseur horizontal lié à une variable texte contenant un entier."""

    def __init__(self, parent: tk.Misc, variable: tk.StringVar, *, from_: int, to: int,
                 command: Callable | None = None, bg: str | None = None, width: int = 240) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0,
                         cursor="hand2", takefocus=1, height=28, width=width)
        self.variable = variable
        self._from, self._to = from_, to
        self._command = command
        self._images: list[tk.PhotoImage] = []
        self._track = Shape(radius=4, fill="#0B1712", border=P.LINE, inner_shadow=0.4, pad=2)
        self._fill = Shape(radius=4, fill="#5BC994", fill_bottom="#2A9A86", highlight=0.3,
                           highlight_color="#F0FFF7", pad=2)
        self.variable.trace_add("write", lambda *_: self._draw())
        for sequence, handler in (
            ("<Button-1>", self._on_pointer), ("<B1-Motion>", self._on_pointer),
            ("<KeyPress-Left>", lambda _e: self._nudge(-1)),
            ("<KeyPress-Right>", lambda _e: self._nudge(1)),
            ("<Configure>", lambda _e: self._draw()),
        ):
            tk.Canvas.bind(self, sequence, handler)
        self._draw()

    def value(self) -> int | None:
        try:
            return int(str(self.variable.get()).strip())
        except ValueError:
            return None

    def _geometry(self) -> tuple[float, float]:
        width = max(self.winfo_width(), int(self.cget("width")))
        return 12.0, width - 12.0

    def _set(self, value: int) -> None:
        value = max(self._from, min(self._to, value))
        if value != self.value():
            self.variable.set(str(value))
            if self._command is not None:
                self._command()

    def _on_pointer(self, event) -> None:
        self.focus_set()
        left, right = self._geometry()
        t = (event.x - left) / max(1.0, right - left)
        self._set(round(self._from + t * (self._to - self._from)))

    def _nudge(self, delta: int) -> None:
        current = self.value() or self._from
        self._set(current + delta)

    def _draw(self) -> None:
        self.delete("all")
        left, right = self._geometry()
        value = self.value()
        value = self._from if value is None else max(self._from, min(self._to, value))
        t = (value - self._from) / max(1, self._to - self._from)
        x = left + t * (right - left)
        track = hbar(self, self._track, int(right - left) + 8, 12)
        fill = hbar(self, self._fill, max(12, int(x - left) + 8), 12)
        knob = circle(self, 18, "#F6FCF8", "#CFE2D7", highlight=0.4,
                      shadow=Shadow(1, 4, 0.5, P.SHADOW), pad=4, border=P.EMERALD,
                      border_alpha=0.5)
        self._images = [track, fill, knob]
        self.create_image(left - 4, 14, image=track, anchor="w")
        self.create_image(left - 4, 14, image=fill, anchor="w")
        self.create_image(x, 14, image=knob)


# ------------------------------------------------------------- indicateurs


class Meter(tk.Canvas):
    """Barre de progression fine (force d'un mot de passe)."""

    def __init__(self, parent: tk.Misc, *, bg: str | None = None, height: int = 10,
                 width: int = 160) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0,
                         height=height, width=width)
        self._fraction = 0.0
        self._color = P.EMERALD
        self._images: list[tk.PhotoImage] = []
        tk.Canvas.bind(self, "<Configure>", lambda _e: self._draw())

    def set(self, fraction: float, color: str) -> None:
        self._fraction = max(0.0, min(1.0, fraction))
        self._color = color
        self._draw()

    def _draw(self) -> None:
        self.delete("all")
        width = max(self.winfo_width(), int(self.cget("width")))
        height = int(self.cget("height"))
        track = hbar(self, Shape(radius=3, fill="#0F1F18", pad=1), width, height)
        images = [track]
        self.create_image(0, 0, image=track, anchor="nw")
        if self._fraction > 0:
            fill_w = max(height, int(width * self._fraction))
            fill = hbar(self, Shape(radius=3, fill=P.mix(self._color, "#ffffff", 0.12),
                                    fill_bottom=P.mix(self._color, "#000000", 0.18),
                                    highlight=0.25, pad=1), fill_w, height)
            images.append(fill)
            self.create_image(0, 0, image=fill, anchor="nw")
        self._images = images


class ScoreRing(tk.Canvas):
    """Anneau de score en dégradé avec la valeur au centre."""

    def __init__(self, parent: tk.Misc, score: int, *, size: int = 118, bg: str | None = None) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0,
                         width=size, height=size)
        color = P.score_color(score)
        self._image = ring(self, size, 10, score / 100, P.mix(color, "#ffffff", 0.15),
                           P.mix(color, P.TEAL, 0.45), "#1E3329")
        self.create_image(size / 2, size / 2, image=self._image)
        self.create_text(size / 2, size / 2 - 6, text=str(score), fill=P.TEXT,
                         font=P.font(self, "stat"))
        self.create_text(size / 2, size / 2 + 20, text="sur 100", fill=P.TEXT_3,
                         font=P.font(self, "caption"))


class Countdown(tk.Canvas):
    """Petit anneau de compte à rebours (code 2FA)."""

    def __init__(self, parent: tk.Misc, *, size: int = 26, bg: str | None = None) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0,
                         width=size, height=size)
        self._size = size
        self._image: tk.PhotoImage | None = None

    def set(self, fraction: float | None, urgent: bool = False) -> None:
        self.delete("all")
        if fraction is None:
            self._image = None
            return
        color = P.AMBER if urgent else P.EMERALD_HI
        steps = round(fraction * 30) / 30
        self._image = ring(self, self._size, 3.5, steps, color, color, "#1E3329")
        self.create_image(self._size / 2, self._size / 2, image=self._image)


# ---------------------------------------------------------------- listes


class ListView(tk.Canvas):
    """Liste défilante dessinée, avec une API proche de ``ttk.Treeview``.

    ``insert("", "end", iid=..., values=(...), tags=(...))``, ``delete``,
    ``get_children``, ``selection``, ``selection_set``, ``item``, ``see``…
    """

    ROW_HEIGHT = 40
    SELECT = Shape(radius=10, fill="#21392F", fill_bottom="#1D342A", border=P.EMERALD,
                   border_alpha=0.22, highlight=0.06, highlight_color=P.MINT, pad=0)
    HOVER = Shape(radius=10, fill="#1A2E25", pad=0)

    def __init__(self, parent: tk.Misc, *, columns: tuple[tuple[str, float], ...] = (),
                 on_select: Callable[[str], None] | None = None,
                 on_activate: Callable[[str], None] | None = None,
                 empty_text: str = "Rien à afficher", bg: str | None = None,
                 height: int = 200, width: int = 240) -> None:
        super().__init__(parent, bg=bg or bg_of(parent), highlightthickness=0, bd=0,
                         takefocus=1, height=height, width=width)
        self._columns = columns
        self._on_select = on_select
        self._on_activate = on_activate
        self._empty_text = empty_text
        self._order: list[str] = []
        self._rows: dict[str, dict] = {}
        self._selected: str | None = None
        self._hover: str | None = None
        self._images: dict[str, list[tk.PhotoImage]] = {}
        self._width = 0
        self._font = P.font(self, "body")
        self._font_sm = P.font(self, "body_sm")
        for sequence, handler in (
            ("<Configure>", lambda _e: self.redraw()),
            ("<Motion>", self._on_motion), ("<Leave>", self._on_leave),
            ("<Button-1>", self._on_click), ("<Double-Button-1>", self._on_double),
            ("<MouseWheel>", self._on_wheel),
            ("<Button-4>", lambda _e: self._scroll(-3)), ("<Button-5>", lambda _e: self._scroll(3)),
            ("<KeyPress-Up>", lambda _e: self._step(-1)),
            ("<KeyPress-Down>", lambda _e: self._step(1)),
            ("<KeyPress-Home>", lambda _e: self._jump(0)),
            ("<KeyPress-End>", lambda _e: self._jump(-1)),
            ("<KeyPress-Return>", lambda _e: self._activate_selected()),
        ):
            tk.Canvas.bind(self, sequence, handler)

    # API type Treeview ---------------------------------------------------
    def insert(self, _parent: str = "", _index: str = "end", *, iid: str, values=(), tags=(),
               **data) -> str:
        self._order.append(iid)
        self._rows[iid] = {"values": tuple(values), "tags": tuple(tags), **data}
        self._schedule()
        return iid

    def delete(self, *iids: str) -> None:
        for iid in iids:
            if iid in self._rows:
                del self._rows[iid]
                self._order.remove(iid)
        if self._selected not in self._rows:
            self._selected = None
        if self._hover not in self._rows:
            self._hover = None
        self._schedule()

    def get_children(self, _item: str = "") -> tuple[str, ...]:
        return tuple(self._order)

    def exists(self, iid: str) -> bool:
        return iid in self._rows

    def item(self, iid: str, option: str | None = None):
        row = self._rows[iid]
        return row if option is None else row.get(option)

    def selection(self) -> tuple[str, ...]:
        return (self._selected,) if self._selected else ()

    def selection_set(self, iid: str) -> None:
        if iid in self._rows:
            self._selected = iid
            self._schedule()

    def selection_remove(self, *_iids) -> None:
        self._selected = None
        self._schedule()

    def see(self, iid: str) -> None:
        if iid not in self._rows:
            return
        self.update_idletasks()
        top = self._order.index(iid) * self.ROW_HEIGHT
        view_h = max(1, self.winfo_height())
        total = max(1, len(self._order) * self.ROW_HEIGHT + 8)
        first = self.canvasy(0)
        if top < first:
            self.yview_moveto(top / total)
        elif top + self.ROW_HEIGHT > first + view_h:
            self.yview_moveto((top + self.ROW_HEIGHT - view_h) / total)
        self._draw_scrollbar()

    # Rendu ----------------------------------------------------------------
    def _schedule(self) -> None:
        if not getattr(self, "_pending", False):
            self._pending = True
            self.after_idle(self.redraw)

    def redraw(self) -> None:
        self._pending = False
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        tk.Canvas.delete(self, "all")
        self._images = {}
        self._width = max(self.winfo_width(), 40)
        total = len(self._order) * self.ROW_HEIGHT + 8
        self.configure(scrollregion=(0, 0, self._width, max(total, self.winfo_height())))
        if not self._order:
            self.create_text(self._width / 2, 40, text=self._empty_text, fill=P.TEXT_3,
                             font=self._font_sm, tags="empty")
        for index, iid in enumerate(self._order):
            self._draw_row(iid, index * self.ROW_HEIGHT + 4)
        self._draw_scrollbar()

    def _redraw_row(self, iid: str | None) -> None:
        if iid is None or iid not in self._rows:
            return
        tk.Canvas.delete(self, f"row:{iid}")
        self._draw_row(iid, self._order.index(iid) * self.ROW_HEIGHT + 4)
        self.tag_raise("scrollbar")

    def _row_background(self, iid: str, y: int, tag: str) -> None:
        shape = self.SELECT if iid == self._selected else self.HOVER if iid == self._hover else None
        if shape is None:
            return
        image = hbar(self, shape, self._width - 12, self.ROW_HEIGHT - 4)
        self._images.setdefault(iid, []).append(image)
        self.create_image(4, y, image=image, anchor="nw", tags=(tag,))

    def _draw_row(self, iid: str, y: int) -> None:
        tag = f"row:{iid}"
        self._row_background(iid, y, tag)
        values = self._rows[iid]["values"]
        usable = self._width - 32
        total_weight = sum(weight for _key, weight in self._columns) or 1
        x = 16
        colors = self._rows[iid].get("colors", {})
        for index, ((_key, weight), value) in enumerate(zip(self._columns, values)):
            col_w = usable * weight / total_weight
            font = self._font if index == 0 else self._font_sm
            color = colors.get(index, P.TEXT if index == 0 else P.TEXT_2)
            self.create_text(x, y + (self.ROW_HEIGHT - 4) / 2, text=elide(str(value), font, int(col_w - 12)),
                             anchor="w", fill=color, font=font, tags=(tag,))
            x += col_w

    def _draw_scrollbar(self) -> None:
        tk.Canvas.delete(self, "scrollbar")
        view_h = self.winfo_height()
        total = len(self._order) * self.ROW_HEIGHT + 8
        if total <= view_h or view_h < 10:
            return
        first, last = self.yview()
        top = self.canvasy(0)
        y0 = top + 4 + first * (view_h - 8)
        y1 = top + 4 + last * (view_h - 8)
        x = self._width - 4
        self.create_line(x, y0 + 3, x, y1 - 3, fill="#35574A", width=4, capstyle="round",
                         tags="scrollbar")

    # Interaction -----------------------------------------------------------
    def _row_at(self, y_widget: int) -> str | None:
        index = int((self.canvasy(y_widget) - 4) // self.ROW_HEIGHT)
        if 0 <= index < len(self._order):
            return self._order[index]
        return None

    def _on_motion(self, event) -> None:
        iid = self._row_at(event.y)
        if iid != self._hover:
            previous, self._hover = self._hover, iid
            self._redraw_row(previous)
            self._redraw_row(iid)
            self.configure(cursor="hand2" if iid else "")

    def _on_leave(self, _event=None) -> None:
        previous, self._hover = self._hover, None
        self._redraw_row(previous)

    def _select(self, iid: str, notify: bool = True) -> None:
        previous, self._selected = self._selected, iid
        self._redraw_row(previous)
        self._redraw_row(iid)
        self.see(iid)
        if notify and self._on_select is not None and iid != previous:
            self._on_select(iid)

    def _on_click(self, event) -> None:
        self.focus_set()
        iid = self._row_at(event.y)
        if iid is not None:
            self._select(iid)

    def _on_double(self, event) -> None:
        iid = self._row_at(event.y)
        if iid is not None and self._on_activate is not None:
            self._on_activate(iid)

    def _activate_selected(self) -> None:
        if self._selected and self._on_activate is not None:
            self._on_activate(self._selected)

    def _step(self, delta: int) -> str:
        if not self._order:
            return "break"
        if self._selected is None:
            index = 0 if delta > 0 else len(self._order) - 1
        else:
            index = max(0, min(len(self._order) - 1, self._order.index(self._selected) + delta))
        self._select(self._order[index])
        return "break"

    def _jump(self, index: int) -> str:
        if self._order:
            self._select(self._order[index])
        return "break"

    def _scroll(self, units: int) -> None:
        if len(self._order) * self.ROW_HEIGHT + 8 <= self.winfo_height():
            return
        self.yview_scroll(units, "units")
        self._draw_scrollbar()

    def _on_wheel(self, event) -> None:
        self._scroll(-1 * (event.delta // 120 or (1 if event.delta > 0 else -1)) * 2)


class EntryList(ListView):
    """Liste des entrées : avatar à initiales, titre, identifiant, repères."""

    ROW_HEIGHT = 58

    def __init__(self, parent: tk.Misc, **kwargs) -> None:
        super().__init__(parent, empty_text="Aucune entrée", **kwargs)
        self._title_font = P.font(self, "h3")
        self._avatar_font = P.font(self, "avatar")
        self.configure(yscrollincrement=self.ROW_HEIGHT // 2)

    @staticmethod
    def initials(title: str) -> str:
        words = [w for w in title.replace("-", " ").replace("_", " ").split() if w[:1].isalnum()]
        if not words:
            return "?"
        if len(words) == 1:
            return words[0][0].upper()
        return (words[0][0] + words[1][0]).upper()

    @staticmethod
    def tone(title: str) -> tuple[str, str]:
        value = sum(ord(ch) * (i + 1) for i, ch in enumerate(title.casefold()))
        return P.AVATAR_TONES[value % len(P.AVATAR_TONES)]

    def _draw_row(self, iid: str, y: int) -> None:
        tag = f"row:{iid}"
        self._row_background(iid, y, tag)
        row = self._rows[iid]
        title, subtitle = (tuple(row["values"]) + ("", ""))[:2]
        tags = row["tags"]
        mid = y + (self.ROW_HEIGHT - 4) / 2
        images = self._images.setdefault(iid, [])
        if iid == self._selected:
            bar = hbar(self, Shape(radius=2, fill="#6BD8A2", fill_bottom=P.TEAL, pad=0), 4, 26)
            images.append(bar)
            self.create_image(7, mid, image=bar, anchor="w", tags=(tag,))
        top, bottom = self.tone(title)
        avatar = circle(self, 34, top, bottom, highlight=0.25,
                        shadow=Shadow(1, 3, 0.45, P.SHADOW), pad=3)
        images.append(avatar)
        self.create_image(36, mid, image=avatar, tags=(tag,))
        self.create_text(36, mid, text=self.initials(title), fill="#F2FBF6",
                         font=self._avatar_font, tags=(tag,))

        right = self._width - 22
        marks_x = right
        if "risk" in tags:
            dot = circle(self, 8, P.CORAL if "weak" in tags else P.AMBER)
            images.append(dot)
            self.create_image(marks_x - 4, mid, image=dot, tags=(tag,))
            marks_x -= 16
        if "favorite" in tags:
            mark = star(self, 13, P.GOLD)
            images.append(mark)
            self.create_image(marks_x - 6, mid, image=mark, tags=(tag,))
            marks_x -= 18
        text_x = 62
        text_w = int(marks_x - text_x - 6)
        self.create_text(text_x, mid - 9, text=elide(title, self._title_font, text_w), anchor="w",
                         fill=P.TEXT, font=self._title_font, tags=(tag,))
        self.create_text(text_x, mid + 10, text=elide(subtitle or "—", self._font_sm, text_w),
                         anchor="w", fill=P.TEXT_3, font=self._font_sm, tags=(tag,))


# ----------------------------------------------------------------- puces


class ChipGroup(tk.Frame):
    """Filtres exclusifs sous forme de puces."""

    def __init__(self, parent: tk.Misc, variable: tk.StringVar, options: Iterable[str], *,
                 command: Callable | None = None) -> None:
        super().__init__(parent, bg=bg_of(parent))
        self.variable = variable
        self._command = command
        self.buttons: dict[str, Button] = {}
        for option in options:
            button = Button(self, option, lambda value=option: self._choose(value),
                            variant="chip", size="xs", pad=2)
            button.pack(side="left", padx=(0, 2))
            self.buttons[option] = button
        variable.trace_add("write", lambda *_: self.refresh())
        self.refresh()

    def _choose(self, value: str) -> None:
        self.variable.set(value)
        if self._command is not None:
            self._command()

    def refresh(self) -> None:
        current = self.variable.get()
        for option, button in self.buttons.items():
            wanted = "chip_on" if option == current else "chip"
            if button._variant != wanted:
                button.configure(variant=wanted)


def popup_menu(parent: tk.Misc) -> tk.Menu:
    return tk.Menu(
        parent, tearoff=0, bg=P.SURFACE_HI, fg=P.TEXT, activebackground="#24493A",
        activeforeground=P.TEXT, disabledforeground=P.TEXT_3, bd=0, relief="flat",
        font=P.font(parent, "body"), activeborderwidth=6,
    )


def label(parent: tk.Misc, text: str = "", *, kind: str = "body", color: str = P.TEXT,
          textvariable: tk.StringVar | None = None, wraplength: int = 0, **kwargs) -> tk.Label:
    return tk.Label(
        parent, text=text, textvariable=textvariable, bg=bg_of(parent), fg=color,
        font=P.font(parent, kind), wraplength=wraplength, justify="left", anchor="w", bd=0,
        padx=0, pady=0, **kwargs,
    )
