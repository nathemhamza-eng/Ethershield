"""Boîtes de dialogue (générateur, mot de passe maître, audit, historique,
sauvegarde, confirmation), dessinées avec le kit :mod:`src.ui`."""

from __future__ import annotations

import math
import tkinter as tk
from typing import Callable

from .audit import ISSUE_LABELS, AuditReport, score_label
from .backup import MIN_BACKUP_PASSWORD_LENGTH
from .clipboard import SecureClipboard
from .password_generator import (
    DIGITS,
    MAX_LENGTH,
    MIN_LENGTH,
    SYMBOLS,
    PasswordOptions,
    estimate_password_entropy,
    generate_password,
    password_entropy_bits,
    strength_label,
)
from .ui import palette as P
from .ui.paint import panel
from .ui.widgets import (
    PAD,
    TILE,
    TILE_ACTIVE,
    WELL_PANEL,
    Button,
    Field,
    ListView,
    Meter,
    ScoreRing,
    Slider,
    Stage,
    Toggle,
    label,
)
from .vault import (
    MIN_MASTER_PASSWORD_LENGTH,
    Entry,
    TamperedVaultError,
    Vault,
    VaultError,
)


class BaseDialog(tk.Toplevel):
    """Fenêtre modale : fond en dégradé et une carte ombrée centrée."""

    MARGIN = 14
    INSET = 26

    def __init__(self, parent: tk.Misc, title: str, *, width: int = 440) -> None:
        super().__init__(parent)
        self.withdraw()
        self.result = None
        self._min_width = width
        self.title(title)
        self.configure(bg=P.BG_BOTTOM)
        self.resizable(False, False)
        self.transient(parent.winfo_toplevel())
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.bind("<Escape>", lambda _event: self.close())
        self.stage = Stage(self, top=P.BG_TOP, bottom=P.BG_BOTTOM)
        self.stage.pack(fill="both", expand=True)
        m = self.MARGIN
        self.body = self.stage.card(lambda w, h: (m, m, w - 2 * m, h - 2 * m), inset=self.INSET)

    def heading(self, title: str, subtitle: str = "") -> None:
        label(self.body, title, kind="h2").pack(anchor="w", padx=PAD)
        if subtitle:
            label(self.body, subtitle, kind="body_sm", color=P.TEXT_2,
                  wraplength=self._min_width - 20).pack(anchor="w", padx=PAD, pady=(4, 0))
        tk.Frame(self.body, bg=self.body.cget("bg"), height=14).pack()

    def field_label(self, parent: tk.Misc, text: str) -> tk.Label:
        widget = label(parent, text, kind="label", color=P.TEXT_2)
        widget.pack(anchor="w", padx=PAD, pady=(8, 0))
        return widget

    def footer(self) -> tk.Frame:
        row = tk.Frame(self.body, bg=self.body.cget("bg"))
        row.pack(fill="x", side="bottom", pady=(16, 0))
        return row

    def fit(self) -> None:
        self.body.update_idletasks()
        extra = 2 * (self.MARGIN + self.INSET)
        width = max(self._min_width, self.body.winfo_reqwidth()) + extra
        height = self.body.winfo_reqheight() + extra
        self.stage.configure(width=width, height=height)
        self.update_idletasks()
        parent = self.master
        try:
            x = parent.winfo_rootx() + (parent.winfo_width() - width) // 2
            y = parent.winfo_rooty() + (parent.winfo_height() - height) // 2
        except tk.TclError:
            x = y = 120
        self.geometry(f"{width}x{height}+{max(x, 0)}+{max(y, 0)}")

    def close(self) -> None:
        self.destroy()

    _close = close

    def show(self):
        self.fit()
        self.deiconify()
        self.wait_visibility()
        self.grab_set()
        self.focus_force()
        self.wait_window(self)
        return self.result


class _PasswordView(tk.Canvas):
    """Affichage du mot de passe généré, coloré par type de caractère."""

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent, bg=parent.cget("bg"), highlightthickness=0, bd=0, height=80,
                         width=360)
        self._image = None
        self._large = P.font(self, "mono_lg")
        self._small = P.font(self, "mono")
        self.text = tk.Text(self, bg=P.WELL, fg=P.TEXT, relief="flat", bd=0, highlightthickness=0,
                            wrap="char", height=1, width=10, font=self._large, cursor="arrow",
                            selectbackground=P.SELECTION, insertwidth=0, padx=0, pady=0)
        self.text.tag_configure("digit", foreground=P.EMERALD_HI)
        self.text.tag_configure("symbol", foreground=P.GOLD)
        self.text.tag_configure("center", justify="center")
        self._window = self.create_window(0, 0, anchor="nw", window=self.text)
        self._value = ""
        tk.Canvas.bind(self, "<Configure>", lambda _e: self._layout())

    def set(self, value: str) -> None:
        self._value = value
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        for char in value:
            tag = "digit" if char in DIGITS else "symbol" if char in SYMBOLS else ""
            self.text.insert("end", char, (tag, "center") if tag else ("center",))
        self.text.configure(state="disabled")
        self._layout()

    def _layout(self) -> None:
        width = max(self.winfo_width(), 200)
        inner = width - 2 * PAD - 32
        font = self._large if self._large.measure(self._value or "x") <= inner * 2 else self._small
        lines = max(1, min(4, math.ceil(font.measure(self._value or "x") / max(1, inner))))
        line_h = font.metrics("linespace")
        height = lines * line_h + 30 + 2 * PAD
        if int(self.cget("height")) != height:
            tk.Canvas.configure(self, height=height)
        self.text.configure(font=font, height=lines)
        self._image = panel(self, WELL_PANEL, width, height)
        self.delete("bg")
        self.create_image(0, 0, image=self._image, anchor="nw", tags="bg")
        self.tag_lower("bg")
        self.coords(self._window, PAD + 16, PAD + 15)
        self.itemconfigure(self._window, width=inner, height=lines * line_h)


class PasswordGeneratorDialog(BaseDialog):
    """Générateur de mots de passe robustes (``secrets``)."""

    def __init__(self, parent: tk.Misc, clipboard: SecureClipboard) -> None:
        super().__init__(parent, "Générateur", width=430)
        self._clipboard = clipboard
        self._current_password = ""
        self._password_var = tk.StringVar(master=self)
        self._strength_var = tk.StringVar(master=self)
        self._error_var = tk.StringVar(master=self)
        self._feedback_var = tk.StringVar(master=self)
        self._length_var = tk.StringVar(master=self, value="20")
        self._lower_var = tk.BooleanVar(master=self, value=True)
        self._upper_var = tk.BooleanVar(master=self, value=True)
        self._digits_var = tk.BooleanVar(master=self, value=True)
        self._symbols_var = tk.BooleanVar(master=self, value=True)
        self._avoid_var = tk.BooleanVar(master=self, value=True)
        self.bind("<Return>", lambda _event: self._use())
        self._build()
        self._regenerate()

    def _build(self) -> None:
        body = self.body
        self.heading("Générateur", "Tirage cryptographique avec le module secrets.")
        self._view = _PasswordView(body)
        self._view.pack(fill="x")
        strength = tk.Frame(body, bg=body.cget("bg"))
        strength.pack(fill="x", padx=PAD, pady=(8, 0))
        self._meter = Meter(strength, width=120)
        self._meter.pack(side="left", pady=2)
        self._strength_label = label(strength, textvariable=self._strength_var, kind="body_sm",
                                     color=P.TEXT_2)
        self._strength_label.pack(side="left", padx=(10, 0))

        length = tk.Frame(body, bg=body.cget("bg"))
        length.pack(fill="x", padx=PAD, pady=(18, 0))
        label(length, "Longueur", kind="label", color=P.TEXT_2).pack(side="left")
        label(length, textvariable=self._length_var, kind="h3").pack(side="right")
        self._slider = Slider(body, self._length_var, from_=MIN_LENGTH, to=64,
                              command=self._regenerate)
        self._slider.pack(fill="x", pady=(4, 6))

        grid = tk.Frame(body, bg=body.cget("bg"))
        grid.pack(fill="x", padx=PAD, pady=(6, 0))
        grid.grid_columnconfigure(0, weight=1)
        grid.grid_columnconfigure(1, weight=1)
        for index, (text, variable) in enumerate((
            ("Minuscules", self._lower_var), ("Majuscules", self._upper_var),
            ("Chiffres", self._digits_var), ("Symboles", self._symbols_var),
        )):
            Toggle(grid, variable, text, command=self._regenerate).grid(
                row=index // 2, column=index % 2, sticky="w", pady=4
            )
        Toggle(body, self._avoid_var, "Éviter 0/O, 1/l/I", command=self._regenerate).pack(
            anchor="w", padx=PAD, pady=(4, 0)
        )
        label(body, textvariable=self._error_var, kind="body_sm", color=P.CORAL,
              wraplength=400).pack(anchor="w", padx=PAD, pady=(10, 0))
        label(body, textvariable=self._feedback_var, kind="body_sm", color=P.EMERALD_HI,
              wraplength=400).pack(anchor="w", padx=PAD)

        row = self.footer()
        Button(row, "Nouveau tirage", self._regenerate).pack(side="left")
        self._copy_button = Button(row, "Copier", self._copy)
        self._copy_button.pack(side="left", padx=(4, 0))
        self._use_button = Button(row, "Utiliser", self._use, variant="primary")
        self._use_button.pack(side="right")

    def _password_options(self) -> PasswordOptions:
        raw_length = str(self._length_var.get()).strip()
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("La longueur doit être un nombre entier.") from exc
        return PasswordOptions(
            length=length,
            use_lowercase=self._lower_var.get(),
            use_uppercase=self._upper_var.get(),
            use_digits=self._digits_var.get(),
            use_symbols=self._symbols_var.get(),
            avoid_ambiguous=self._avoid_var.get(),
        )

    def _set_result_buttons_enabled(self, enabled: bool) -> None:
        state = ["!disabled"] if enabled else ["disabled"]
        self._use_button.state(state)
        self._copy_button.state(state)

    def _regenerate(self) -> None:
        self._feedback_var.set("")
        try:
            options = self._password_options()
            password = generate_password(options)
            bits = password_entropy_bits(options)
        except ValueError as exc:
            self._current_password = ""
            self._password_var.set("")
            self._view.set("")
            self._strength_var.set("")
            self._meter.set(0, P.CORAL)
            self._error_var.set(str(exc))
            self._set_result_buttons_enabled(False)
            return
        self._current_password = password
        self._password_var.set(password)
        self._view.set(password)
        self._error_var.set("")
        self._strength_var.set(f"{strength_label(bits)} · {bits:.0f} bits d'entropie")
        self._meter.set(min(1.0, bits / 128), P.strength_color(bits))
        self._set_result_buttons_enabled(True)

    def _copy(self) -> None:
        if not self._current_password:
            return
        try:
            self._clipboard.copy(self._current_password)
        except (ValueError, tk.TclError) as exc:
            self._error_var.set(f"Presse-papiers inaccessible : {exc}")
            return
        self._feedback_var.set(f"Copié. Effacé dans {self._clipboard.clear_after_seconds} s.")

    def _use(self) -> None:
        if not self._current_password:
            return
        self.result = self._current_password
        self.destroy()

    def close(self) -> None:
        self.result = None
        self.destroy()

    _close = close


class ChangeMasterPasswordDialog(BaseDialog):
    """Changement du mot de passe maître (nouveau sel, re-chiffrement)."""

    def __init__(self, parent: tk.Misc, vault: Vault) -> None:
        super().__init__(parent, "Mot de passe maître", width=400)
        self._vault = vault
        self.changed = False
        self.tampered = False
        self._current_var = tk.StringVar(master=self)
        self._new_var = tk.StringVar(master=self)
        self._confirm_var = tk.StringVar(master=self)
        self._show_var = tk.BooleanVar(master=self, value=False)
        self._error_var = tk.StringVar(master=self)
        self._hint_var = tk.StringVar(master=self, value=f"{MIN_MASTER_PASSWORD_LENGTH} caractères minimum.")
        self.bind("<Return>", lambda _event: self._submit())
        self._new_var.trace_add("write", self._update_hint)

        self.heading("Changer le mot de passe maître",
                     "Toutes les entrées sont re-chiffrées avec un nouveau sel.")
        self._fields: list[Field] = []
        for text, variable in (
            ("Mot de passe actuel", self._current_var),
            ("Nouveau mot de passe", self._new_var),
            ("Confirmation", self._confirm_var),
        ):
            self.field_label(self.body, text)
            field = Field(self.body, variable, show="•")
            field.pack(fill="x")
            self._fields.append(field)
            if variable is self._new_var:
                hint = tk.Frame(self.body, bg=self.body.cget("bg"))
                hint.pack(fill="x", padx=PAD, pady=(2, 0))
                self._meter = Meter(hint, width=90, height=8)
                self._meter.pack(side="left", pady=3)
                self._hint_label = label(hint, textvariable=self._hint_var, kind="caption",
                                         color=P.TEXT_3)
                self._hint_label.pack(side="left", padx=(8, 0))
        Toggle(self.body, self._show_var, "Afficher", command=self._toggle_visibility).pack(
            anchor="w", padx=PAD, pady=(10, 0)
        )
        label(self.body, textvariable=self._error_var, kind="body_sm", color=P.CORAL,
              wraplength=380).pack(anchor="w", padx=PAD, pady=(8, 0))
        row = self.footer()
        Button(row, "Annuler", self.close, variant="ghost").pack(side="left")
        Button(row, "Changer", self._submit, variant="primary").pack(side="right")
        self.after(60, lambda: self._fields[0].focus_set() if self.winfo_exists() else None)

    def _toggle_visibility(self) -> None:
        mask = "" if self._show_var.get() else "•"
        for field in self._fields:
            field.configure(show=mask)

    def _update_hint(self, *_args) -> None:
        password = self._new_var.get()
        if not password:
            self._hint_var.set(f"{MIN_MASTER_PASSWORD_LENGTH} caractères minimum.")
            self._meter.set(0, P.CORAL)
            self._hint_label.configure(fg=P.TEXT_3)
            return
        bits = estimate_password_entropy(password)
        self._hint_var.set(f"{strength_label(bits)} · {bits:.0f} bits")
        self._meter.set(min(1.0, bits / 110), P.strength_color(bits))
        self._hint_label.configure(fg=P.strength_color(bits))

    def _submit(self) -> None:
        current, new, confirm = self._current_var.get(), self._new_var.get(), self._confirm_var.get()
        if not current:
            self._error_var.set("Saisissez votre mot de passe actuel.")
            self._fields[0].set_error(True)
            return
        if len(new) < MIN_MASTER_PASSWORD_LENGTH:
            self._error_var.set(f"Le nouveau mot de passe doit faire au moins "
                                f"{MIN_MASTER_PASSWORD_LENGTH} caractères.")
            self._fields[1].set_error(True)
            return
        if new != confirm:
            self._error_var.set("Les deux nouveaux mots de passe sont différents.")
            self._fields[2].set_error(True)
            return
        try:
            self._vault.change_master_password(current, new)
        except TamperedVaultError as exc:
            self.tampered = True
            self._error_var.set(str(exc))
            return
        except (VaultError, OSError) as exc:
            self._error_var.set(str(exc))
            self._fields[0].set_error(True)
            return
        self.changed = True
        self.destroy()

    def show(self) -> bool:
        super().show()
        return self.changed


class AuditDialog(BaseDialog):
    """Tableau de bord de sécurité : score et mots de passe à risque."""

    FILTERS = (
        ("all", "Tous les points"),
        ("breached", "Divulgués"),
        ("weak", "Faibles"),
        ("reused", "Réutilisés"),
        ("old", "Anciens"),
        ("no_2fa", "Sans 2FA"),
    )
    KIND_COLORS = {"breached": P.CORAL, "weak": P.CORAL, "reused": P.AMBER, "old": P.LIME,
                   "no_2fa": P.TEXT_3}
    CHECK_BREACHES = "__breach__"

    def __init__(self, parent: tk.Misc, report: AuditReport,
                 on_open: Callable[[str], None] | None = None, *,
                 can_check_breaches: bool = False) -> None:
        super().__init__(parent, "Sécurité", width=700)
        self.report = report
        self._on_open = on_open
        self._can_check = can_check_breaches and not report.breach_checked
        self._kind = "all"
        self._tiles: dict[str, tuple[tk.Canvas, int]] = {}
        self._tile_images: dict[str, tk.PhotoImage] = {}
        self._build()
        self._populate()

    def _build(self) -> None:
        body = self.body
        top = tk.Frame(body, bg=body.cget("bg"))
        top.pack(fill="x")
        ScoreRing(top, self.report.score).pack(side="left", padx=(PAD, 0))
        text = tk.Frame(top, bg=body.cget("bg"))
        text.pack(side="left", padx=(22, 0), fill="x", expand=True)
        label(text, score_label(self.report.score), kind="title",
              color=P.score_color(self.report.score)).pack(anchor="w")
        at_risk = len(self.report.at_risk)
        summary = (
            f"{self.report.total} entrée(s) analysée(s) sur cet ordinateur. "
            + (f"{at_risk} mot(s) de passe à remplacer en priorité." if at_risk
               else "Aucun mot de passe faible ni réutilisé.")
        )
        label(text, summary, kind="body", color=P.TEXT_2, wraplength=440).pack(anchor="w", pady=(4, 0))

        tiles = tk.Frame(body, bg=body.cget("bg"))
        tiles.pack(fill="x", pady=(20, 6))
        data = (
            ("breached", "Fuites" if self.report.breach_checked else "Fuites · vérifier",
             len(self.report.breached) if self.report.breach_checked else None),
            ("weak", "Faibles", len(self.report.weak)),
            ("reused", "Réutilisés", len(self.report.reused)),
            ("old", "Plus d'un an", len(self.report.old)),
            ("no_2fa", "Sans 2FA", len(self.report.without_2fa)),
        )
        for column, (kind, text_value, count) in enumerate(data):
            tiles.grid_columnconfigure(column, weight=1, uniform="tiles")
            tile = tk.Canvas(tiles, bg=body.cget("bg"), highlightthickness=0, bd=0, height=78,
                             width=120, cursor="hand2")
            tile.grid(row=0, column=column, sticky="ew", padx=(0 if column == 0 else 10, 0))
            color = (P.TEXT_3 if count is None else
                     self.KIND_COLORS[kind] if count else P.EMERALD_HI)
            tile.bind("<Configure>", lambda _e, k=kind: self._draw_tile(k))
            tile.bind("<Button-1>", lambda _e, k=kind: self._on_tile(k))
            self._tiles[kind] = (tile, count)
            tile._meta = (text_value, count, color)  # type: ignore[attr-defined]

        header = tk.Frame(body, bg=body.cget("bg"))
        header.pack(fill="x", pady=(12, 4))
        self._list_title = tk.StringVar(master=self)
        label(header, textvariable=self._list_title, kind="h3").pack(side="left", padx=PAD)
        Button(header, "Tout afficher", lambda: self.set_filter("all"), variant="ghost",
               size="sm").pack(side="right")
        self.tree = ListView(body, columns=(("title", 0.3), ("issue", 0.3), ("detail", 0.4)),
                             on_activate=lambda _iid: self._open_selected(),
                             empty_text="Rien à signaler.", height=250)
        self.tree.pack(fill="both", expand=True)

        row = self.footer()
        Button(row, "Fermer", self.close, variant="ghost").pack(side="left")
        Button(row, "Ouvrir l'entrée", self._open_selected, variant="primary").pack(side="right")
        if self._can_check:
            Button(row, "Vérifier les fuites", self.request_breach_check,
                   variant="secondary").pack(side="right", padx=(0, 6))

    def request_breach_check(self) -> None:
        """Ferme le dialogue en demandant une vérification en ligne."""
        self.result = self.CHECK_BREACHES
        self.destroy()

    def _on_tile(self, kind: str) -> None:
        if kind == "breached" and self._can_check:
            self.request_breach_check()
        else:
            self.set_filter(kind)

    def _draw_tile(self, kind: str) -> None:
        tile, _count = self._tiles[kind]
        text_value, count, color = tile._meta  # type: ignore[attr-defined]
        width, height = tile.winfo_width(), tile.winfo_height()
        if width < 20:
            return
        shape = TILE_ACTIVE if kind == self._kind else TILE
        image = panel(tile, shape, width, height)
        self._tile_images[kind] = image
        tile.delete("all")
        tile.create_image(0, 0, image=image, anchor="nw")
        tile.create_text(16, 26, text="—" if count is None else str(count), fill=color,
                         font=P.font(tile, "stat"), anchor="w")
        tile.create_text(16, 54, text=text_value, fill=P.TEXT_2, font=P.font(tile, "body_sm"),
                         anchor="w")

    def set_filter(self, kind: str) -> None:
        self._kind = kind
        self._populate()

    def _populate(self) -> None:
        for kind in self._tiles:
            self._draw_tile(kind)
        issues = [i for i in self.report.issues if self._kind == "all" or i.kind == self._kind]
        self._list_title.set(f"{dict(self.FILTERS)[self._kind]} · {len(issues)}")
        self.tree.delete(*self.tree.get_children())
        for index, issue in enumerate(issues):
            self.tree.insert(
                "", "end", iid=f"{index}:{issue.entry_id}",
                values=(issue.title, ISSUE_LABELS[issue.kind], issue.detail),
                colors={1: self.KIND_COLORS[issue.kind]},
            )

    def _open_selected(self) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        entry_id = selection[0].split(":", 1)[1]
        self.result = entry_id
        self.destroy()
        if self._on_open is not None:
            self._on_open(entry_id)


class PasswordHistoryDialog(BaseDialog):
    """Anciens mots de passe d'une entrée."""

    def __init__(self, parent: tk.Misc, entry: Entry, clipboard: SecureClipboard) -> None:
        super().__init__(parent, "Historique", width=460)
        self._entry = entry
        self._clipboard = clipboard
        self._revealed = False
        self.heading(f"Historique · {entry.title}",
                     "Les 10 derniers mots de passe, chiffrés avec l'entrée.")
        rows = min(6, max(2, len(entry.password_history)))
        self.tree = ListView(self.body, columns=(("password", 0.6), ("changed", 0.4)),
                             on_activate=lambda _iid: self._copy(),
                             height=rows * ListView.ROW_HEIGHT + 8)
        self.tree.pack(fill="both", expand=True)
        self._feedback = tk.StringVar(master=self)
        label(self.body, textvariable=self._feedback, kind="body_sm",
              color=P.EMERALD_HI).pack(anchor="w", padx=PAD, pady=(8, 0))
        row = self.footer()
        self._reveal_button = Button(row, "Afficher", self._toggle, variant="ghost")
        self._reveal_button.pack(side="left")
        Button(row, "Copier", self._copy, variant="ghost").pack(side="left")
        Button(row, "Restaurer", self._restore, variant="primary").pack(side="right")
        self._populate()

    def _populate(self) -> None:
        selected = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for index, item in enumerate(self._entry.password_history):
            shown = item.password if self._revealed else "•" * min(14, len(item.password))
            self.tree.insert("", "end", iid=str(index),
                             values=(shown, P.format_timestamp(item.changed_at)))
        if selected:
            self.tree.selection_set(selected[0])
        elif self._entry.password_history:
            self.tree.selection_set("0")

    def _selected(self):
        selection = self.tree.selection()
        return self._entry.password_history[int(selection[0])] if selection else None

    def _toggle(self) -> None:
        self._revealed = not self._revealed
        self._reveal_button.configure(text="Masquer" if self._revealed else "Afficher")
        self._populate()

    def _copy(self) -> None:
        item = self._selected()
        if item is None:
            return
        self._clipboard.copy(item.password)
        self._feedback.set(f"Copié. Effacé dans {self._clipboard.clear_after_seconds} s.")

    def _restore(self) -> None:
        item = self._selected()
        if item is None:
            return
        self.result = item.password
        self.destroy()


class BackupPasswordDialog(BaseDialog):
    """Mot de passe d'une sauvegarde chiffrée."""

    def __init__(self, parent: tk.Misc, *, confirm: bool) -> None:
        super().__init__(parent, "Sauvegarde", width=390)
        self._confirm_required = confirm
        self.heading(
            "Exporter une sauvegarde" if confirm else "Importer une sauvegarde",
            "Choisissez un mot de passe pour ce fichier. Il sera demandé à la restauration."
            if confirm else "Mot de passe choisi lors de l'export.",
        )
        self._password = tk.StringVar(master=self)
        self._confirm = tk.StringVar(master=self)
        self._error = tk.StringVar(master=self)
        self.entries: list[Field] = []
        fields = [("Mot de passe", self._password)]
        if confirm:
            fields.append(("Confirmation", self._confirm))
        for text, variable in fields:
            self.field_label(self.body, text)
            field = Field(self.body, variable, show="•")
            field.pack(fill="x")
            field.bind("<Return>", lambda _event: self.submit())
            self.entries.append(field)
        label(self.body, textvariable=self._error, kind="body_sm", color=P.CORAL,
              wraplength=360).pack(anchor="w", padx=PAD, pady=(8, 0))
        row = self.footer()
        Button(row, "Annuler", self.close, variant="ghost").pack(side="left")
        Button(row, "Exporter" if confirm else "Importer", self.submit, variant="primary").pack(side="right")
        self.after(60, lambda: self.entries[0].focus_set() if self.winfo_exists() else None)

    def submit(self) -> None:
        password = self._password.get()
        if self._confirm_required:
            if len(password) < MIN_BACKUP_PASSWORD_LENGTH:
                self._error.set(f"Au moins {MIN_BACKUP_PASSWORD_LENGTH} caractères.")
                self.entries[0].set_error(True)
                return
            if password != self._confirm.get():
                self._error.set("Les deux mots de passe sont différents.")
                self.entries[1].set_error(True)
                return
        elif not password:
            self._error.set("Saisissez le mot de passe de la sauvegarde.")
            self.entries[0].set_error(True)
            return
        self.result = password
        self.destroy()


class ConfirmDialog(BaseDialog):
    def __init__(self, parent: tk.Misc, title: str, message: str, *, confirm_text: str,
                 danger: bool) -> None:
        super().__init__(parent, title, width=380)
        self.result = False
        self.heading(title, message)
        row = self.footer()
        Button(row, "Annuler", self.close, variant="ghost").pack(side="left")
        Button(row, confirm_text, self._confirm,
               variant="danger" if danger else "primary").pack(side="right")
        self.bind("<Return>", lambda _event: self._confirm())

    def _confirm(self) -> None:
        self.result = True
        self.destroy()


class MessageDialog(BaseDialog):
    def __init__(self, parent: tk.Misc, title: str, message: str) -> None:
        super().__init__(parent, title, width=380)
        self.heading(title, message)
        row = self.footer()
        Button(row, "OK", self.close, variant="primary").pack(side="right")
        self.bind("<Return>", lambda _event: self.close())


def ask_confirmation(parent: tk.Misc, title: str, message: str, *,
                     confirm_text: str = "Confirmer", danger: bool = False) -> bool:
    return bool(ConfirmDialog(parent, title, message, confirm_text=confirm_text,
                              danger=danger).show())


def show_message(parent: tk.Misc, title: str, message: str) -> None:
    MessageDialog(parent, title, message).show()
