from __future__ import annotations

import pytest

from src.ui import palette as P
from src.ui.paint import Shadow, Shape, gradient_strip, hex_to_rgb, mix, render_shape

tk = pytest.importorskip("tkinter")


def _pixel(rgba: bytes, width: int, x: int, y: int) -> tuple[int, int, int, int]:
    i = (y * width + x) * 4
    return tuple(rgba[i : i + 4])  # type: ignore[return-value]


def test_mix_and_hex_helpers():
    assert hex_to_rgb("#3FB27F") == (0x3F, 0xB2, 0x7F)
    assert mix("#000000", "#ffffff", 0.5) == "#808080"
    assert mix(P.EMERALD, P.EMERALD, 0.3) == P.EMERALD.lower()


def test_rounded_shape_is_antialiased_and_transparent_outside():
    shape = Shape(radius=8, fill="#3FB27F")
    rgba = render_shape(shape, 40, 24)
    assert _pixel(rgba, 40, 0, 0)[3] == 0  # coin arrondi : transparent
    assert _pixel(rgba, 40, 20, 12) == (0x3F, 0xB2, 0x7F, 255)  # centre opaque
    edge_alphas = {_pixel(rgba, 40, x, 1)[3] for x in range(1, 8)}
    assert any(0 < a < 255 for a in edge_alphas)  # bord anticrénelé


def test_vertical_gradient_and_highlight():
    shape = Shape(radius=4, fill="#ffffff", fill_bottom="#000000")
    rgba = render_shape(shape, 20, 40)
    top, bottom = _pixel(rgba, 20, 10, 4), _pixel(rgba, 20, 10, 36)
    assert top[0] > bottom[0]
    lit = render_shape(Shape(radius=4, fill="#204030", highlight=0.6), 20, 20)
    flat = render_shape(Shape(radius=4, fill="#204030"), 20, 20)
    assert _pixel(lit, 20, 10, 0)[1] > _pixel(flat, 20, 10, 0)[1]  # arête supérieure éclairée


def test_drop_shadow_extends_below_shape():
    shape = Shape(radius=6, fill="#3FB27F", shadow=Shadow(offset=4, blur=6, alpha=0.6), pad=12)
    rgba = render_shape(shape, 60, 50)
    below = _pixel(rgba, 60, 30, 50 - 12 + 3)[3]
    above = _pixel(rgba, 60, 30, 12 - 3)[3]
    assert below > 100 and below > above


def test_gradient_strip_is_monotonic():
    strip = gradient_strip(50, ((0.0, "#ffffff"), (50.0, "#000000")), width=1)
    values = [strip[y * 4] for y in range(50)]
    assert values[0] > values[25] > values[-1]


def test_widgets_behave(root):
    from src.ui.widgets import Button, ChipGroup, EntryList, Field, Toggle

    frame = tk.Frame(root, bg=P.SURFACE)
    frame.pack()
    clicks = []
    button = Button(frame, "Valider", lambda: clicks.append(1), variant="primary")
    button.pack()
    button.invoke()
    button.state(["disabled"])
    button.invoke()
    assert clicks == [1]
    assert button.state() == ("disabled",)
    button.configure(text="Envoyer")
    assert button.cget("text") == "Envoyer"

    var = tk.StringVar(master=root)
    field = Field(frame, var, show="•", actions=[("Copier", lambda: None)])
    field.pack()
    field.configure(show="")
    assert field.entry.cget("show") == ""
    var.set("abc")
    assert field.get() == "abc"

    flag = tk.BooleanVar(master=root, value=False)
    toggled = []
    toggle = Toggle(frame, flag, "Option", command=lambda: toggled.append(flag.get()))
    toggle.pack()
    toggle.toggle()
    assert flag.get() is True and toggled == [True]

    choice = tk.StringVar(master=root, value="A")
    chips = ChipGroup(frame, choice, ("A", "B"))
    chips.pack()
    chips.buttons["B"].invoke()
    assert choice.get() == "B"
    assert chips.buttons["B"]._variant == "chip_on"

    selected = []
    entries = EntryList(frame, on_select=selected.append)
    entries.pack()
    for name in ("Alpha", "Beta", "Gamma Delta"):
        entries.insert("", "end", iid=name, values=(name, "x"), tags=("favorite",))
    root.update()
    assert entries.get_children() == ("Alpha", "Beta", "Gamma Delta")
    entries._step(1)
    entries._step(1)
    assert selected == ["Alpha", "Beta"]
    entries.delete("Beta")
    assert entries.selection() == ()
    assert EntryList.initials("Gamma Delta") == "GD"
    assert EntryList.initials("github") == "G"
    assert EntryList.tone("x") in P.AVATAR_TONES
