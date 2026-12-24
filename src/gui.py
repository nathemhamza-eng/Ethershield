"""Interface graphique Tkinter de Hide & Keep (thème « forêt »).

Écran de déverrouillage, liste des entrées, éditeur, 2FA, audit, historique,
sauvegardes et import CSV. Les composants visuels sont dans :mod:`src.ui`.
"""

from __future__ import annotations

import csv
import os
import queue
import re
import threading
import tkinter as tk
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog
from typing import Callable
from urllib.parse import urlparse

from .audit import audit_entries, password_weakness, score_label
from .backup import BACKUP_EXTENSION, BackupError, export_backup, read_backup, read_csv_file
from .breach import BreachChecker, BreachCheckError
from .clipboard import SecureClipboard
from .dialogs import (
    AuditDialog,
    BackupPasswordDialog,
    ChangeMasterPasswordDialog,
    PasswordGeneratorDialog,
    PasswordHistoryDialog,
    ask_confirmation,
    show_message,
)
from .logo import logo_photo
from .password_generator import estimate_password_entropy, strength_label
from .totp import TotpConfig, format_code, parse_totp, seconds_remaining, totp_code
from .ui import palette as P
from .ui.paint import circle
from .ui.widgets import (
    PAD,
    Button,
    ChipGroup,
    Countdown,
    EntryList,
    Field,
    Meter,
    Stage,
    TextArea,
    Toggle,
    label,
    popup_menu,
)
from .vault import (
    MIN_MASTER_PASSWORD_LENGTH,
    Entry,
    EntryNotFoundError,
    EntryValidationError,
    ImportResult,
    InvalidMasterPasswordError,
    TamperedVaultError,
    Vault,
    VaultError,
    VaultLockedError,
    default_vault_path,
)

__all__ = ["HideAndKeepApp", "PasswordGeneratorDialog", "ChangeMasterPasswordDialog", "main"]

APP_NAME = "Hide & Keep"
AUTO_LOCK_MS = 5 * 60 * 1000
HEADER = 76
SIDEBAR_WIDTH = 330


class HideAndKeepApp:
    """Application principale Hide & Keep."""

    FILTER_ALL = "Tout"
    FILTER_FAVORITES = "Favoris"
    FILTER_AT_RISK = "À risque"
    FILTER_WITH_2FA = "2FA"
    FOLDER_ALL = ""
    FOLDER_NONE = "\x00"

    _WIDGET_REFS = (
        "_stage", "_unlock_error_label", "_master_var", "_confirm_var", "_master_entry",
        "_confirm_entry", "_unlock_show_var", "_unlock_hint_label", "_unlock_meter",
        "_tree", "_search_var", "_search_entry", "_count_var", "_filter_var",
        "_filter_chips", "_folder_filter_var", "_folder_filter_button", "_audit_button",
        "_editor_heading_var", "_editor_subtitle_var", "_var_title", "_var_username",
        "_var_password", "_var_url", "_var_folder", "_folder_field", "_var_favorite",
        "_var_totp", "_totp_entry", "_show_totp_var", "_totp_code_var", "_totp_timer_var",
        "_totp_code_label", "_totp_timer_label", "_totp_ring", "_totp_copy_button",
        "_notes_text", "_show_password_var", "_password_entry", "_title_entry",
        "_save_button", "_delete_button", "_history_button", "_strength_var",
        "_strength_label", "_strength_meter", "_breach_button", "_breach_var", "_breach_label",
    )

    def __init__(self, root: tk.Tk, vault_path: str | Path | None = None) -> None:
        self.root = root
        self.vault = Vault(vault_path if vault_path is not None else default_vault_path())
        self.clipboard = SecureClipboard(root)
        self.clipboard.set_status_callback(self._set_status)

        self._auto_lock_job: str | None = None
        self._totp_job: str | None = None
        self._totp_cache: tuple[str, TotpConfig | None, str] = ("", None, "")
        self._modal_depth = 0
        self._current_entry_id: str | None = None
        self._entry_by_id: dict[str, Entry] = {}
        self._at_risk: frozenset[str] = frozenset()
        self._weak: frozenset[str] = frozenset()
        self._filter_map: dict[str, Callable[[Entry], bool]] = {}
        self._folder_choices: list[str] = []
        self._logo_cache: dict[int, tk.PhotoImage] = {}
        self._icon_images: list[tk.PhotoImage] = []
        self._images: list[tk.PhotoImage] = []
        # Vérification des fuites (Have I Been Pwned) : résultats en mémoire seulement.
        self._breach_counts: dict[str, int] | None = None
        self._breach_consent = False
        self._breach_fetch = None  # remplaçable dans les tests
        self._breach_busy = False
        self._breach_job: str | None = None
        self._session = 0
        self._reset_widget_refs()

        self._configure_window()
        self._set_window_icon()
        self._build_footer()
        self.container = tk.Frame(root, bg=P.BG_BOTTOM)
        self.container.pack(fill="both", expand=True)

        self.root.bind_all("<Any-KeyPress>", self._on_user_activity, add="+")
        self.root.bind_all("<Any-ButtonPress>", self._on_user_activity, add="+")
        for sequence, handler in (
            ("<Control-f>", self._shortcut_search),
            ("<Control-n>", self._shortcut_new),
            ("<Control-l>", self._shortcut_lock),
            ("<Control-g>", self._shortcut_generate),
        ):
            self.root.bind_all(sequence, handler, add="+")

        self._show_unlock_view()

    def _reset_widget_refs(self) -> None:
        for name in self._WIDGET_REFS:
            setattr(self, name, None)

    # ----------------------------------------------------------- fenêtre

    def _configure_window(self) -> None:
        self.root.title(APP_NAME)
        self.root.configure(bg=P.BG_BOTTOM)
        width, height = 1180, 800
        try:
            width = min(width, self.root.winfo_screenwidth() - 60)
            height = min(height, self.root.winfo_screenheight() - 90)
        except tk.TclError:
            pass
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(min(1000, width), min(680, height))
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.update_idletasks()
        try:
            x = max(0, (self.root.winfo_screenwidth() - width) // 2)
            y = max(0, (self.root.winfo_screenheight() - height) // 2 - 20)
            self.root.geometry(f"{width}x{height}+{x}+{y}")
        except tk.TclError:
            pass

    def _set_window_icon(self) -> None:
        try:
            self._icon_images = [logo_photo(self.root, size) for size in (64, 48, 32, 16)]
            self.root.iconphoto(True, *self._icon_images)
        except tk.TclError:
            self._icon_images = []

    def _logo(self, size: int) -> tk.PhotoImage | None:
        if size not in self._logo_cache:
            try:
                self._logo_cache[size] = logo_photo(self.root, size)
            except tk.TclError:
                return None
        return self._logo_cache[size]

    def _build_footer(self) -> None:
        self._status_var = tk.StringVar(master=self.root, value="")
        self.footer = tk.Canvas(self.root, height=30, bg=P.BG_BOTTOM, highlightthickness=0, bd=0)
        self.footer.pack(side="bottom", fill="x")
        caption = P.font(self.root, "caption")
        self._status_item = self.footer.create_text(24, 15, anchor="w", fill=P.TEXT_3,
                                                    font=P.font(self.root, "body_sm"))
        self._shortcuts_item = self.footer.create_text(
            0, 15, anchor="e", fill="#4F6A5D", font=caption,
            text="Ctrl+N nouvelle · Ctrl+F rechercher · Ctrl+G générer · Ctrl+L verrouiller",
        )
        self.footer.bind("<Configure>", lambda e: self.footer.coords(self._shortcuts_item, e.width - 24, 15))
        self._status_var.trace_add(
            "write", lambda *_: self.footer.itemconfigure(self._status_item, text=self._status_var.get())
        )

    def _set_status(self, message: str, *, error: bool = False) -> None:
        self._status_var.set(message)
        try:
            self.footer.itemconfigure(self._status_item, fill=P.CORAL if error else P.TEXT_2)
        except tk.TclError:
            pass

    def _set_busy(self, busy: bool) -> None:
        try:
            self.root.configure(cursor="watch" if busy else "")
            self.root.update_idletasks()
        except tk.TclError:
            pass

    def _clear_container(self) -> None:
        self._cancel_totp()
        for widget in self.container.winfo_children():
            widget.destroy()
        self._reset_widget_refs()
        self._images = []

    def _run_modal(self, func: Callable[[], object]) -> object:
        """Interaction modale : le verrouillage automatique est suspendu."""
        self._modal_depth += 1
        self._cancel_auto_lock()
        try:
            return func()
        finally:
            self._modal_depth = max(0, self._modal_depth - 1)
            self._reset_auto_lock()

    # ------------------------------------------------------ déverrouillage

    def _show_unlock_view(self) -> None:
        self._clear_container()
        stage = Stage(self.container)
        stage.pack(fill="both", expand=True)
        self._stage = stage
        creating = not self.vault.exists()

        glow = stage.glow(520, P.EMERALD, 0.17)
        logo = self._logo(72)
        logo_item = stage.create_image(0, 0, image=logo) if logo else None
        title_item = stage.create_text(0, 0, text=APP_NAME, fill=P.TEXT, font=P.font(self.root, "hero"))
        tagline_item = stage.create_text(
            0, 0, fill=P.TEXT_2, font=P.font(self.root, "body"),
            text="Vos mots de passe, chiffrés sur cet ordinateur.",
        )
        path_item = stage.create_text(0, 0, text=str(self.vault.path), fill="#4F6A5D",
                                      font=P.font(self.root, "caption"))

        card_width = 420
        card = stage.card(lambda w, h: self._unlock_card_rect(w, h, card), inset=28)
        self._unlock_card = card

        def place(width: int, height: int) -> None:
            x, y, w, h = self._unlock_card_rect(width, height, card)
            cx = width / 2
            stage.coords(glow, cx, y - 40)
            if logo_item:
                stage.coords(logo_item, cx, y - 128)
            stage.coords(title_item, cx, y - 64)
            stage.coords(tagline_item, cx, y - 34)
            stage.coords(path_item, cx, y + h + 24)

        stage.on_layout(place)

        label(card, "Créer votre coffre" if creating else "Bon retour", kind="h2").pack(anchor="w", padx=PAD)
        label(
            card,
            "Ce mot de passe n'est stocké nulle part. Sans lui, le coffre ne peut pas être ouvert."
            if creating else "Saisissez votre mot de passe maître.",
            kind="body_sm", color=P.TEXT_2, wraplength=card_width - 70,
        ).pack(anchor="w", padx=PAD, pady=(4, 14))

        self._master_var = tk.StringVar(master=self.root)
        self._unlock_show_var = tk.BooleanVar(master=self.root, value=False)
        label(card, "Mot de passe maître", kind="label", color=P.TEXT_2).pack(anchor="w", padx=PAD)
        self._master_entry = Field(card, self._master_var, show="•",
                                   actions=[("Afficher", self._toggle_unlock_visibility)])
        self._master_entry.pack(fill="x", pady=(4, 0))
        submit = self._submit_create if creating else self._submit_unlock
        self._master_entry.bind("<Return>", lambda _event: submit())

        if creating:
            meter_row = tk.Frame(card, bg=P.SURFACE)
            meter_row.pack(fill="x", padx=PAD, pady=(6, 0))
            self._unlock_meter = Meter(meter_row, width=90, height=8)
            self._unlock_meter.pack(side="left", pady=3)
            self._unlock_hint_label = label(
                meter_row, f"{MIN_MASTER_PASSWORD_LENGTH} caractères minimum, une phrase c'est mieux.",
                kind="caption", color=P.TEXT_3,
            )
            self._unlock_hint_label.pack(side="left", padx=(8, 0))
            self._master_var.trace_add("write", self._update_master_hint)

            self._confirm_var = tk.StringVar(master=self.root)
            label(card, "Confirmation", kind="label", color=P.TEXT_2).pack(anchor="w", padx=PAD, pady=(12, 0))
            self._confirm_entry = Field(card, self._confirm_var, show="•")
            self._confirm_entry.pack(fill="x", pady=(4, 0))
            self._confirm_entry.bind("<Return>", lambda _event: self._submit_create())

        self._unlock_error_label = label(card, "", kind="body_sm", color=P.CORAL,
                                         wraplength=card_width - 70)
        self._unlock_error_label.pack(fill="x", padx=PAD, pady=(10, 0))
        Button(card, "Créer le coffre" if creating else "Déverrouiller", submit,
               variant="primary", fill=True).pack(fill="x", pady=(8, 0))

        stage.settle()
        focus_widget = self._master_entry
        self.root.after(80, lambda: focus_widget.focus_set() if focus_widget.winfo_exists() else None)

    @staticmethod
    def _unlock_card_rect(width: int, height: int, card: tk.Frame) -> tuple[int, int, int, int]:
        card_w = 420
        card_h = card.winfo_reqheight() + 56
        block = 170 + card_h
        top = max(20, (height - block) // 2)
        return (width - card_w) // 2, top + 170, card_w, card_h

    def _set_unlock_error(self, message: str) -> None:
        if self._unlock_error_label is not None:
            try:
                self._unlock_error_label.configure(text=message)
                if self._master_entry is not None:
                    self._master_entry.set_error(bool(message))
                if self._stage is not None:
                    self._stage.relayout()
            except tk.TclError:
                pass
        elif message:
            self._set_status(message, error=True)

    def _toggle_unlock_visibility(self) -> None:
        if self._unlock_show_var is None:
            return
        self._unlock_show_var.set(not self._unlock_show_var.get())
        mask = "" if self._unlock_show_var.get() else "•"
        for field in (self._master_entry, self._confirm_entry):
            if field is not None:
                field.configure(show=mask)
        if self._master_entry is not None and self._master_entry.actions:
            self._master_entry.actions[0].configure(text="Masquer" if not mask else "Afficher")

    def _update_master_hint(self, *_args) -> None:
        if self._unlock_hint_label is None or self._master_var is None:
            return
        password = self._master_var.get()
        if not password:
            self._unlock_hint_label.configure(
                text=f"{MIN_MASTER_PASSWORD_LENGTH} caractères minimum, une phrase c'est mieux.",
                fg=P.TEXT_3,
            )
            self._unlock_meter.set(0, P.CORAL)
            return
        bits = estimate_password_entropy(password)
        self._unlock_hint_label.configure(text=f"{strength_label(bits)} · {bits:.0f} bits",
                                          fg=P.strength_color(bits))
        self._unlock_meter.set(min(1.0, bits / 110), P.strength_color(bits))

    def _submit_create(self) -> None:
        if self._master_var is None or self._confirm_var is None:
            return
        password, confirm = self._master_var.get(), self._confirm_var.get()
        if len(password) < MIN_MASTER_PASSWORD_LENGTH:
            self._set_unlock_error(
                f"Le mot de passe maître doit faire au moins {MIN_MASTER_PASSWORD_LENGTH} caractères."
            )
            return
        if password != confirm:
            self._set_unlock_error("Les deux mots de passe sont différents.")
            if self._confirm_entry is not None:
                self._confirm_entry.set_error(True)
            return
        self._set_unlock_error("")
        self._set_busy(True)
        try:
            self.vault.initialize(password)
            self.vault.unlock(password)
        except (VaultError, OSError) as exc:
            self._set_unlock_error(str(exc))
            return
        finally:
            self._set_busy(False)
        self._master_var.set("")
        self._confirm_var.set("")
        self._show_vault_view()
        self._set_status("Coffre créé. Ajoutez votre première entrée.")

    def _submit_unlock(self) -> None:
        if self._master_var is None:
            return
        password = self._master_var.get()
        if not password:
            self._set_unlock_error("Saisissez votre mot de passe maître.")
            return
        self._set_unlock_error("")
        self._set_busy(True)
        try:
            self.vault.unlock(password)
        except InvalidMasterPasswordError as exc:
            self._master_var.set("")
            self._set_unlock_error(str(exc))
            self._focus_master_entry()
            return
        except TamperedVaultError as exc:
            self._master_var.set("")
            self._set_unlock_error(f"Base falsifiée ou corrompue : {exc}")
            return
        except VaultError as exc:
            self._set_unlock_error(str(exc))
            return
        finally:
            self._set_busy(False)
        self._master_var.set("")
        self._show_vault_view()
        count = len(self.vault.list_entries())
        message = f"Coffre ouvert · {count} entrée(s)."
        if self._at_risk:
            message += f" {len(self._at_risk)} mot(s) de passe à revoir."
        self._set_status(message)

    def _focus_master_entry(self) -> None:
        if self._master_entry is not None:
            try:
                self._master_entry.focus_set()
            except tk.TclError:
                pass

    # ------------------------------------------------------- vue du coffre

    def _show_vault_view(self) -> None:
        self._clear_container()
        self._entry_by_id = {}
        self._current_entry_id = None

        stage = Stage(self.container, header=HEADER)
        stage.pack(fill="both", expand=True)
        self._stage = stage
        self._build_header(stage)
        top = HEADER - 6
        sidebar = stage.card(lambda w, h: (22, top, SIDEBAR_WIDTH, h - top - 16), inset=18)
        editor = stage.card(
            lambda w, h: (22 + SIDEBAR_WIDTH + 18, top, w - SIDEBAR_WIDTH - 62, h - top - 16),
            inset=26,
        )
        self._build_sidebar(sidebar)
        self._build_editor(editor)
        self._refresh_entry_list(select_id=None)
        self._reset_editor()
        self._reset_auto_lock()
        self._schedule_totp()

    def _build_header(self, stage: Stage) -> None:
        logo = self._logo(34)
        y = HEADER / 2 - 4
        if logo is not None:
            stage.create_image(28, y, image=logo, anchor="w")
        brand = P.font(self.root, "brand")
        stage.create_text(72, y, text=APP_NAME, anchor="w", fill=P.TEXT, font=brand)
        dot = circle(self.root, 7, P.EMERALD_HI)
        self._images.append(dot)
        x = 72 + brand.measure(APP_NAME) + 18
        stage.create_image(x, y + 1, image=dot)
        stage.create_text(x + 10, y + 1, text="Déverrouillé", anchor="w", fill=P.TEXT_3,
                          font=P.font(self.root, "body_sm"))

        lock = Button(stage, "Verrouiller", self._lock, variant="secondary", size="sm", bg=P.BG_TOP)
        tools = Button(stage, "Outils  ▾", None, variant="ghost", size="sm", bg=P.BG_TOP)
        tools.configure(command=lambda: self._post_menu(tools, self._tools_menu))
        self._audit_button = Button(stage, "Sécurité", self._open_audit, variant="ghost",
                                    size="sm", bg=P.BG_TOP)
        menu = popup_menu(self.root)
        menu.add_command(label="Exporter une sauvegarde chiffrée…", command=self._export_backup)
        menu.add_command(label="Importer une sauvegarde…", command=self._import_backup)
        menu.add_command(label="Importer un fichier CSV…", command=self._import_csv)
        menu.add_separator()
        menu.add_command(label="Changer le mot de passe maître…",
                         command=self._open_change_password_dialog)
        self._tools_menu = menu

        buttons = (lock, tools, self._audit_button)

        def layout_for(index: int):
            def layout(width: int, _height: int):
                right = width - 22
                for button in buttons[:index]:
                    right -= button.winfo_reqwidth() + 4
                return right, y, "e"
            return layout

        for index, button in enumerate(buttons):
            stage.place_widget(button, layout_for(index))

    @staticmethod
    def _post_menu(anchor: tk.Widget, menu: tk.Menu) -> None:
        x = anchor.winfo_rootx()
        y = anchor.winfo_rooty() + anchor.winfo_height() - 4
        try:
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()

    def _build_sidebar(self, sidebar: tk.Frame) -> None:
        head = tk.Frame(sidebar, bg=P.SURFACE)
        head.pack(fill="x", padx=PAD, pady=(2, 10))
        label(head, "Coffre", kind="h2").pack(side="left")
        self._count_var = tk.StringVar(master=self.root, value="")
        label(head, textvariable=self._count_var, kind="body_sm", color=P.TEXT_3).pack(side="right", pady=(4, 0))

        Button(sidebar, "Nouvelle entrée", self._new_entry, variant="primary", fill=True).pack(fill="x")
        self._search_var = tk.StringVar(master=self.root)
        self._search_var.trace_add("write", self._on_search_change)
        self._search_entry = Field(sidebar, self._search_var, icon="search", placeholder="Rechercher")
        self._search_entry.pack(fill="x", pady=(6, 0))

        filters = tk.Frame(sidebar, bg=P.SURFACE)
        filters.pack(fill="x", pady=(8, 0), padx=(PAD - 2, 0))
        self._filter_var = tk.StringVar(master=self.root, value=self.FILTER_ALL)
        self._filter_chips = ChipGroup(
            filters, self._filter_var,
            (self.FILTER_ALL, self.FILTER_FAVORITES, self.FILTER_AT_RISK, self.FILTER_WITH_2FA),
            command=self._on_filter_change,
        )
        self._filter_chips.pack(side="left")
        self._folder_filter_var = tk.StringVar(master=self.root, value=self.FOLDER_ALL)
        self._folder_filter_button = Button(sidebar, "Tous les dossiers  ▾", None, variant="ghost",
                                            size="xs", pad=2)
        self._folder_filter_button.configure(command=self._open_folder_filter_menu)
        self._folder_filter_button.pack(anchor="w", pady=(6, 4), padx=(PAD - 2, 0))

        tk.Frame(sidebar, bg=P.LINE, height=1).pack(fill="x", padx=PAD, pady=(2, 4))
        self._tree = EntryList(sidebar, on_select=self._on_tree_select)
        self._tree.pack(fill="both", expand=True)

    def _field(self, parent: tk.Misc, text: str, variable: tk.StringVar, row: int, column: int, *,
               columnspan: int = 1, **options) -> Field:
        cell = tk.Frame(parent, bg=P.SURFACE)
        cell.grid(row=row, column=column, columnspan=columnspan, sticky="ew",
                  padx=(0 if column == 0 else 10, 0), pady=(0, 6))
        label(cell, text, kind="label", color=P.TEXT_2).pack(anchor="w", padx=PAD)
        field = Field(cell, variable, **options)
        field.pack(fill="x", pady=(3, 0))
        field.bind("<Control-Return>", lambda _event: self._save_entry())
        field.cell = cell  # type: ignore[attr-defined]
        return field

    def _build_editor(self, editor: tk.Frame) -> None:
        head = tk.Frame(editor, bg=P.SURFACE)
        head.pack(fill="x", padx=PAD)
        titles = tk.Frame(head, bg=P.SURFACE)
        titles.pack(side="left", fill="x", expand=True)
        self._editor_heading_var = tk.StringVar(master=self.root, value="Nouvelle entrée")
        label(titles, textvariable=self._editor_heading_var, kind="title").pack(anchor="w")
        self._editor_subtitle_var = tk.StringVar(master=self.root)
        label(titles, textvariable=self._editor_subtitle_var, kind="caption", color=P.TEXT_3).pack(anchor="w", pady=(2, 0))
        self._var_favorite = tk.BooleanVar(master=self.root, value=False)
        Toggle(head, self._var_favorite, "Favori", command=self._on_favorite_toggle,
               color=P.GOLD).pack(side="right", pady=(6, 0))

        form = tk.Frame(editor, bg=P.SURFACE)
        form.pack(fill="both", expand=True, pady=(18, 0))
        form.grid_columnconfigure(0, weight=1, uniform="form")
        form.grid_columnconfigure(1, weight=1, uniform="form")

        self._var_title = tk.StringVar(master=self.root)
        self._var_folder = tk.StringVar(master=self.root)
        self._var_username = tk.StringVar(master=self.root)
        self._var_url = tk.StringVar(master=self.root)
        self._var_password = tk.StringVar(master=self.root)
        self._var_totp = tk.StringVar(master=self.root)
        self._show_password_var = tk.BooleanVar(master=self.root, value=False)
        self._show_totp_var = tk.BooleanVar(master=self.root, value=False)
        self._var_password.trace_add("write", self._update_password_strength)

        self._title_entry = self._field(form, "Titre", self._var_title, 0, 0)
        self._folder_field = self._field(form, "Dossier", self._var_folder, 0, 1,
                                         actions=[("▾", self._open_folder_menu)])
        self._field(form, "Identifiant", self._var_username, 1, 0,
                    actions=[("Copier", self._copy_username)])
        self._field(form, "Site web", self._var_url, 2, 0, actions=[("Ouvrir", self._open_url)])
        self._password_entry = self._field(
            form, "Mot de passe", self._var_password, 1, 1, show="•", mono=True,
            actions=[("Afficher", self._toggle_password_visibility), ("Copier", self._copy_password)],
        )

        tools = tk.Frame(form, bg=P.SURFACE)
        tools.grid(row=2, column=1, sticky="new", padx=(10, 0))
        meter_row = tk.Frame(tools, bg=P.SURFACE)
        meter_row.pack(fill="x", padx=PAD, pady=(2, 0))
        self._strength_meter = Meter(meter_row, width=110, height=8)
        self._strength_meter.pack(side="left", pady=4)
        self._strength_var = tk.StringVar(master=self.root)
        self._strength_label = label(meter_row, textvariable=self._strength_var, kind="caption",
                                     color=P.TEXT_3)
        self._strength_label.pack(side="left", padx=(8, 0))
        buttons = tk.Frame(tools, bg=P.SURFACE)
        buttons.pack(fill="x", pady=(4, 0))
        Button(buttons, "Générer", self._open_generator, variant="secondary", size="sm").pack(side="left")
        self._history_button = Button(buttons, "Historique (0)", self._open_history,
                                      variant="ghost", size="sm")
        self._history_button.pack(side="left", padx=(2, 0))
        self._breach_button = Button(buttons, "Fuites ?", self._check_password_breach,
                                     variant="ghost", size="sm")
        self._breach_button.pack(side="left")
        self._breach_var = tk.StringVar(master=self.root)
        self._breach_label = label(tools, textvariable=self._breach_var, kind="caption",
                                   color=P.TEXT_3, wraplength=360)
        self._breach_label.pack(anchor="w", padx=PAD)
        self._var_password.trace_add("write", lambda *_: self._breach_var.set("")
                                     if self._breach_var is not None else None)

        self._totp_entry = self._field(
            form, "Clé 2FA", self._var_totp, 3, 0, show="•", mono=True,
            actions=[("Afficher", self._toggle_totp_visibility)],
        )
        code = tk.Frame(form, bg=P.SURFACE)
        code.grid(row=3, column=1, sticky="ew", padx=(10, 0), pady=(0, 6))
        label(code, "Code", kind="label", color=P.TEXT_2).pack(anchor="w", padx=PAD)
        code_row = tk.Frame(code, bg=P.SURFACE)
        code_row.pack(fill="x", pady=(1, 0), padx=(PAD, 0))
        self._totp_code_var = tk.StringVar(master=self.root)
        self._totp_code_label = label(code_row, textvariable=self._totp_code_var, kind="code",
                                      color=P.EMERALD_HI)
        self._totp_code_label.pack(side="left")
        self._totp_ring = Countdown(code_row)
        self._totp_ring.pack(side="left", padx=(10, 0))
        self._totp_timer_var = tk.StringVar(master=self.root)
        self._totp_timer_label = label(code_row, textvariable=self._totp_timer_var, kind="caption",
                                       color=P.TEXT_3, wraplength=220)
        self._totp_timer_label.pack(side="left", padx=(8, 0))
        self._totp_copy_button = Button(code_row, "Copier", self._copy_totp_code,
                                        variant="secondary", size="sm")
        self._totp_copy_button.pack(side="right")

        notes_cell = tk.Frame(form, bg=P.SURFACE)
        notes_cell.grid(row=4, column=0, columnspan=2, sticky="nsew")
        form.grid_rowconfigure(4, weight=1)
        label(notes_cell, "Notes", kind="label", color=P.TEXT_2).pack(anchor="w", padx=PAD)
        notes = TextArea(notes_cell, height_lines=3)
        notes.pack(fill="both", expand=True, pady=(3, 0))
        self._notes_text = notes.text
        self._notes_text.bind("<Control-Return>", lambda _event: (self._save_entry(), "break")[1])

        actions = tk.Frame(editor, bg=P.SURFACE)
        actions.pack(fill="x", pady=(14, 0))
        self._save_button = Button(actions, "Enregistrer", self._save_entry, variant="primary")
        self._save_button.pack(side="left")
        self._delete_button = Button(actions, "Supprimer", self._delete_entry, variant="danger")
        self._delete_button.pack(side="left", padx=(4, 0))
        self._delete_button.state(["disabled"])
        label(actions, "Ctrl+Entrée pour enregistrer", kind="caption", color="#4F6A5D").pack(side="right", padx=PAD)

    # ------------------------------------------------------ liste / éditeur

    def _build_filter_map(self) -> dict[str, Callable[[Entry], bool]]:
        return {
            self.FILTER_ALL: lambda entry: True,
            self.FILTER_FAVORITES: lambda entry: entry.favorite,
            self.FILTER_AT_RISK: lambda entry: entry.id in self._at_risk,
            self.FILTER_WITH_2FA: lambda entry: entry.has_totp,
        }

    def _folder_predicate(self) -> Callable[[Entry], bool]:
        wanted = self._folder_filter_var.get() if self._folder_filter_var is not None else ""
        if wanted == self.FOLDER_ALL:
            return lambda entry: True
        if wanted == self.FOLDER_NONE:
            return lambda entry: not entry.folder
        return lambda entry: entry.folder == wanted

    def _set_folder_filter(self, value: str) -> None:
        if self._folder_filter_var is None:
            return
        self._folder_filter_var.set(value)
        text = ("Tous les dossiers" if value == self.FOLDER_ALL
                else "Sans dossier" if value == self.FOLDER_NONE else value)
        if self._folder_filter_button is not None:
            self._folder_filter_button.configure(text=f"{text}  ▾")
        self._on_filter_change()

    def _open_folder_filter_menu(self) -> None:
        menu = popup_menu(self.root)
        menu.add_command(label="Tous les dossiers", command=lambda: self._set_folder_filter(self.FOLDER_ALL))
        menu.add_command(label="Sans dossier", command=lambda: self._set_folder_filter(self.FOLDER_NONE))
        if self._folder_choices:
            menu.add_separator()
            for folder in self._folder_choices:
                menu.add_command(label=folder, command=lambda f=folder: self._set_folder_filter(f))
        self._post_menu(self._folder_filter_button, menu)

    def _open_folder_menu(self) -> None:
        if self._folder_field is None:
            return
        menu = popup_menu(self.root)
        if not self._folder_choices:
            menu.add_command(label="Saisissez un nom pour créer un dossier", state="disabled")
        for folder in self._folder_choices:
            menu.add_command(label=folder, command=lambda f=folder: self._var_folder.set(f))
        menu.add_separator()
        menu.add_command(label="Aucun dossier", command=lambda: self._var_folder.set(""))
        self._post_menu(self._folder_field, menu)

    def _on_search_change(self, *_args) -> None:
        if self._tree is not None and self.vault.is_unlocked:
            self._refresh_entry_list(select_id=self._current_entry_id)

    def _on_filter_change(self, _event=None) -> None:
        if self._tree is not None and self.vault.is_unlocked:
            self._refresh_entry_list(select_id=self._current_entry_id)

    def _refresh_entry_list(self, select_id: str | None = None, *, load: bool = False) -> None:
        if self._tree is None or not self.vault.is_unlocked:
            return
        query = self._search_var.get() if self._search_var is not None else ""
        try:
            all_entries = self.vault.list_entries()
            searched = self.vault.search(query) if query.strip() else all_entries
            self._folder_choices = self.vault.folders()
        except VaultError as exc:
            self._handle_vault_error(exc)
            return

        self._entry_by_id = {entry.id: entry for entry in all_entries}
        report = audit_entries(all_entries, breach_counts=self._breach_counts)
        self._at_risk = report.at_risk
        self._weak = frozenset(report.weak) | frozenset(report.breached)
        if self._audit_button is not None:
            self._audit_button.configure(text=f"Sécurité · {report.score}" if all_entries else "Sécurité")
        self._filter_map = self._build_filter_map()
        if self._folder_filter_var is not None:
            current = self._folder_filter_var.get()
            if current not in (self.FOLDER_ALL, self.FOLDER_NONE) and current not in self._folder_choices:
                self._folder_filter_var.set(self.FOLDER_ALL)
                if self._folder_filter_button is not None:
                    self._folder_filter_button.configure(text="Tous les dossiers  ▾")
        category = self._filter_var.get() if self._filter_var is not None else self.FILTER_ALL
        if category not in self._filter_map:
            category = self.FILTER_ALL
            self._filter_var.set(category)
        predicate, in_folder = self._filter_map[category], self._folder_predicate()
        visible = [entry for entry in searched if predicate(entry) and in_folder(entry)]

        self._tree.delete(*self._tree.get_children())
        for entry in visible:
            tags = []
            if entry.id in self._at_risk:
                tags += ["risk", "weak" if entry.id in self._weak else "reused"]
            if entry.favorite:
                tags.append("favorite")
            subtitle = entry.username or urlparse(entry.url if "://" in entry.url else f"//{entry.url}").netloc or entry.folder
            self._tree.insert("", "end", iid=entry.id, values=(entry.title, subtitle), tags=tags)
        if self._count_var is not None:
            filtered = bool(query.strip()) or category != self.FILTER_ALL or (
                self._folder_filter_var is not None and self._folder_filter_var.get() != self.FOLDER_ALL
            )
            total = len(all_entries)
            self._count_var.set(f"{len(visible)} sur {total}" if filtered else
                                f"{total} entrée{'s' if total > 1 else ''}")

        if select_id and self._tree.exists(select_id):
            self._tree.selection_set(select_id)
            self._tree.see(select_id)
        else:
            self._tree.selection_remove()

        if load and select_id and any(entry.id == select_id for entry in visible):
            self._load_entry(select_id)
        elif self._current_entry_id:
            self._update_password_strength()

    def _clear_filters(self) -> None:
        if self._search_var is not None and self._search_var.get():
            self._search_var.set("")
        if self._filter_var is not None:
            self._filter_var.set(self.FILTER_ALL)
        if self._folder_filter_var is not None and self._folder_filter_var.get() != self.FOLDER_ALL:
            self._folder_filter_var.set(self.FOLDER_ALL)
            if self._folder_filter_button is not None:
                self._folder_filter_button.configure(text="Tous les dossiers  ▾")

    def _on_tree_select(self, entry_id: str | None = None) -> None:
        if self._tree is None or not self.vault.is_unlocked:
            return
        if entry_id is None:
            selection = self._tree.selection()
            if not selection:
                return
            entry_id = selection[0]
        if entry_id != self._current_entry_id:
            self._load_entry(entry_id)

    def _set_form_values(self, entry: Entry | None) -> None:
        for variable, value in (
            (self._var_title, entry.title if entry else ""),
            (self._var_username, entry.username if entry else ""),
            (self._var_password, entry.password if entry else ""),
            (self._var_url, entry.url if entry else ""),
            (self._var_folder, entry.folder if entry else ""),
            (self._var_totp, entry.totp if entry else ""),
        ):
            if variable is not None:
                variable.set(value)
        if self._var_favorite is not None:
            self._var_favorite.set(bool(entry and entry.favorite))
        if self._notes_text is not None:
            self._notes_text.delete("1.0", "end")
            if entry:
                self._notes_text.insert("1.0", entry.notes)
        for toggle in (self._show_password_var, self._show_totp_var):
            if toggle is not None:
                toggle.set(False)
        self._apply_password_visibility()
        self._apply_totp_visibility()
        if self._title_entry is not None:
            self._title_entry.set_error(False)
        if self._history_button is not None:
            count = len(entry.password_history) if entry else 0
            self._history_button.configure(text=f"Historique ({count})")
            self._history_button.state(["!disabled"] if count else ["disabled"])
        self._update_totp_display()

    def _reset_editor(self) -> None:
        self._current_entry_id = None
        if self._editor_heading_var is not None:
            self._editor_heading_var.set("Nouvelle entrée")
        if self._editor_subtitle_var is not None:
            self._editor_subtitle_var.set("Titre et mot de passe obligatoires.")
        self._set_form_values(None)
        if self._delete_button is not None:
            self._delete_button.state(["disabled"])
        if self._save_button is not None:
            self._save_button.configure(text="Enregistrer")

    def _load_entry(self, entry_id: str) -> None:
        entry = self._entry_by_id.get(entry_id)
        if entry is None:
            try:
                entry = self.vault.get_entry(entry_id)
            except VaultError as exc:
                self._handle_vault_error(exc)
                return
        self._current_entry_id = entry.id
        if self._editor_heading_var is not None:
            self._editor_heading_var.set("Modifier l'entrée")
        if self._editor_subtitle_var is not None:
            self._editor_subtitle_var.set(
                f"Modifiée le {P.format_timestamp(entry.updated_at)} · "
                f"mot de passe du {P.format_date(entry.password_changed_at)}"
            )
        self._set_form_values(entry)
        if self._delete_button is not None:
            self._delete_button.state(["!disabled"])
        if self._save_button is not None:
            self._save_button.configure(text="Mettre à jour")

    def _new_entry(self) -> None:
        if not self.vault.is_unlocked or self._tree is None:
            return
        self._clear_filters()
        self._tree.selection_remove()
        self._reset_editor()
        if self._title_entry is not None:
            self._title_entry.focus_set()
        self._set_status("Nouvelle entrée.")

    def _apply_password_visibility(self) -> None:
        if self._password_entry is None or self._show_password_var is None:
            return
        shown = self._show_password_var.get()
        self._password_entry.configure(show="" if shown else "•")
        self._password_entry.actions[0].configure(text="Masquer" if shown else "Afficher")

    def _toggle_password_visibility(self) -> None:
        if self._show_password_var is not None:
            self._show_password_var.set(not self._show_password_var.get())
        self._apply_password_visibility()

    def _apply_totp_visibility(self) -> None:
        if self._totp_entry is None or self._show_totp_var is None:
            return
        shown = self._show_totp_var.get()
        self._totp_entry.configure(show="" if shown else "•")
        self._totp_entry.actions[0].configure(text="Masquer" if shown else "Afficher")

    def _toggle_totp_visibility(self) -> None:
        if self._show_totp_var is not None:
            self._show_totp_var.set(not self._show_totp_var.get())
        self._apply_totp_visibility()

    def _update_password_strength(self, *_args) -> None:
        if self._strength_var is None or self._var_password is None:
            return
        password = self._var_password.get()
        if not password:
            self._strength_var.set("")
            if self._strength_meter is not None:
                self._strength_meter.set(0, P.CORAL)
            return
        bits = estimate_password_entropy(password)
        weakness = password_weakness(password)
        reused = sum(1 for e in self._entry_by_id.values()
                     if e.password == password and e.id != self._current_entry_id)
        text = f"Faible : {weakness}" if weakness else f"{strength_label(bits)} · {bits:.0f} bits"
        color = P.CORAL if weakness else P.strength_color(bits)
        if reused:
            plural = "s" if reused > 1 else ""
            text += f" · réutilisé dans {reused} autre{plural} entrée{plural}"
            color = P.CORAL if weakness else P.AMBER
        self._strength_var.set(text)
        if self._strength_label is not None:
            self._strength_label.configure(fg=color)
        if self._strength_meter is not None:
            fraction = 0.15 if weakness else min(1.0, bits / 110)
            self._strength_meter.set(fraction, color)

    def _form_data(self) -> dict[str, object]:
        return {
            "title": self._var_title.get() if self._var_title else "",
            "username": self._var_username.get() if self._var_username else "",
            "password": self._var_password.get() if self._var_password else "",
            "url": self._var_url.get() if self._var_url else "",
            "folder": self._var_folder.get() if self._var_folder else "",
            "favorite": bool(self._var_favorite.get()) if self._var_favorite else False,
            "totp": self._var_totp.get() if self._var_totp else "",
            "notes": self._notes_text.get("1.0", "end-1c") if self._notes_text is not None else "",
        }

    def _save_entry(self) -> None:
        if not self.vault.is_unlocked or self._var_title is None:
            return
        data = self._form_data()
        try:
            if self._current_entry_id:
                entry = self.vault.update_entry(self._current_entry_id, data)
                message = "Entrée mise à jour"
            else:
                entry = self.vault.create_entry(data)
                message = "Entrée enregistrée"
        except (TamperedVaultError, VaultLockedError) as exc:
            self._lock_with_error(f"Opération interrompue : {exc}")
            return
        except EntryValidationError as exc:
            text = str(exc)
            field = (self._title_entry if "Titre" in text else self._password_entry if "Mot de passe" in text
                     else self._totp_entry if "2FA" in text else None)
            if field is not None:
                field.set_error(True)
            self._set_status(text, error=True)
            return
        except (EntryNotFoundError, VaultError) as exc:
            self._set_status(str(exc), error=True)
            return

        if self._breach_counts is not None:
            self._breach_counts.pop(entry.id, None)  # résultat périmé si le mot de passe a changé
        category = self._filter_map.get(self._filter_var.get() if self._filter_var else self.FILTER_ALL)
        if (self._search_var is not None and self._search_var.get()) or (
            category is not None and not category(entry)) or not self._folder_predicate()(entry):
            self._clear_filters()
        self._refresh_entry_list(select_id=entry.id, load=True)
        self._set_status(f"{message} : « {entry.title} ».")

    def _on_favorite_toggle(self) -> None:
        if not self.vault.is_unlocked or self._var_favorite is None or not self._current_entry_id:
            return
        favorite = bool(self._var_favorite.get())
        try:
            entry = self.vault.set_favorite(self._current_entry_id, favorite)
        except (TamperedVaultError, VaultLockedError) as exc:
            self._lock_with_error(f"Opération interrompue : {exc}")
            return
        except VaultError as exc:
            self._set_status(str(exc), error=True)
            return
        self._refresh_entry_list(select_id=entry.id)
        self._set_status(f"« {entry.title} » {'ajoutée aux' if favorite else 'retirée des'} favoris.")

    def _delete_entry(self) -> None:
        if not self.vault.is_unlocked or not self._current_entry_id:
            return
        entry = self._entry_by_id.get(self._current_entry_id)
        title = entry.title if entry is not None else "cette entrée"
        confirmed = self._run_modal(lambda: ask_confirmation(
            self.root, "Supprimer l'entrée",
            f"« {title} » sera supprimée définitivement.",
            confirm_text="Supprimer", danger=True,
        ))
        if not confirmed:
            return
        entry_id = self._current_entry_id
        try:
            self.vault.delete_entry(entry_id)
        except (TamperedVaultError, VaultLockedError) as exc:
            self._lock_with_error(f"Opération interrompue : {exc}")
            return
        except VaultError as exc:
            self._set_status(str(exc), error=True)
            return
        self._refresh_entry_list(select_id=None)
        self._reset_editor()
        self._set_status(f"Entrée supprimée : « {title} ».")

    def _select_entry(self, entry_id: str) -> None:
        if not self.vault.is_unlocked or entry_id not in self._entry_by_id:
            return
        self._clear_filters()
        self._refresh_entry_list(select_id=entry_id, load=True)

    # ----------------------------------------------------- presse-papiers

    def _copy_to_clipboard(self, value: str, what: str) -> None:
        if not value:
            self._set_status(f"Aucun {what} à copier.", error=True)
            return
        try:
            self.clipboard.copy(value)
        except (ValueError, tk.TclError) as exc:
            self._set_status(f"Presse-papiers inaccessible : {exc}", error=True)

    def _copy_password(self) -> None:
        self._copy_to_clipboard(self._var_password.get() if self._var_password else "", "mot de passe")

    def _copy_username(self) -> None:
        self._copy_to_clipboard(self._var_username.get().strip() if self._var_username else "", "identifiant")

    def _open_url(self) -> None:
        raw = self._var_url.get().strip() if self._var_url is not None else ""
        if not raw:
            self._set_status("Aucune adresse à ouvrir.", error=True)
            return
        if "://" in raw:
            url = raw
        elif re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d)", raw):
            url = raw  # schéma sans « // » (javascript:, mailto:…) : refusé ci-dessous
        else:
            url = f"https://{raw}"
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            self._set_status("Seules les adresses http(s) peuvent être ouvertes.", error=True)
            return
        webbrowser.open(url, new=2)
        self._set_status(f"Ouverture de {url}.")

    # ------------------------------------------------------------- 2FA

    def _cancel_totp(self) -> None:
        if self._totp_job is not None:
            try:
                self.root.after_cancel(self._totp_job)
            except tk.TclError:
                pass
            self._totp_job = None

    def _schedule_totp(self) -> None:
        self._cancel_totp()
        if not self.vault.is_unlocked or self._totp_code_var is None:
            return
        self._update_totp_display()
        self._totp_job = self.root.after(1000, self._schedule_totp)

    def _current_totp(self) -> tuple[TotpConfig | None, str]:
        value = self._var_totp.get().strip() if self._var_totp is not None else ""
        if value != self._totp_cache[0]:
            if not value:
                self._totp_cache = (value, None, "")
            else:
                try:
                    self._totp_cache = (value, parse_totp(value), "")
                except ValueError as exc:
                    self._totp_cache = (value, None, str(exc))
        return self._totp_cache[1], self._totp_cache[2]

    def _update_totp_display(self) -> None:
        if self._totp_code_var is None or self._totp_timer_var is None:
            return
        config, error = self._current_totp()
        if self._totp_copy_button is not None:
            self._totp_copy_button.state(["!disabled"] if config else ["disabled"])
        if config is None:
            self._totp_code_var.set("")
            if self._totp_ring is not None:
                self._totp_ring.set(None)
            self._totp_timer_var.set(error or "Collez la clé ou l'URI otpauth:// du site.")
            if self._totp_timer_label is not None:
                self._totp_timer_label.configure(fg=P.CORAL if error else P.TEXT_3)
            return
        remaining = seconds_remaining(config)
        urgent = remaining <= 5
        self._totp_code_var.set(format_code(totp_code(config)))
        self._totp_timer_var.set(f"{remaining} s")
        if self._totp_ring is not None:
            self._totp_ring.set(remaining / config.period, urgent)
        if self._totp_code_label is not None:
            self._totp_code_label.configure(fg=P.AMBER if urgent else P.EMERALD_HI)
        if self._totp_timer_label is not None:
            self._totp_timer_label.configure(fg=P.AMBER if urgent else P.TEXT_3)

    def _copy_totp_code(self) -> None:
        config, _error = self._current_totp()
        if config is None:
            self._set_status("Aucune clé 2FA valide.", error=True)
            return
        self._copy_to_clipboard(totp_code(config), "code 2FA")

    # ------------------------------------------------ générateur, historique

    def _open_generator(self) -> None:
        if not self.vault.is_unlocked or self._var_password is None:
            return
        password = self._run_modal(lambda: PasswordGeneratorDialog(self.root, self.clipboard).show())
        if password and self._var_password is not None:
            self._var_password.set(password)
            if self._show_password_var is not None:
                self._show_password_var.set(True)
            self._apply_password_visibility()
            self._set_status("Mot de passe généré. Enregistrez pour le garder.")

    def _open_history(self) -> None:
        if not self.vault.is_unlocked or not self._current_entry_id:
            return
        entry = self._entry_by_id.get(self._current_entry_id)
        if entry is None or not entry.password_history:
            self._set_status("Pas d'ancien mot de passe pour cette entrée.")
            return
        restored = self._run_modal(lambda: PasswordHistoryDialog(self.root, entry, self.clipboard).show())
        if restored and self._var_password is not None:
            self._var_password.set(restored)
            if self._show_password_var is not None:
                self._show_password_var.set(True)
            self._apply_password_visibility()
            self._set_status("Ancien mot de passe remis dans le formulaire. Mettez à jour pour confirmer.")

    # ------------------------------------------------------------ audit

    def _open_audit(self) -> None:
        if not self.vault.is_unlocked:
            return
        report = audit_entries(self.vault.list_entries(), breach_counts=self._breach_counts)
        result = self._run_modal(
            lambda: AuditDialog(self.root, report, can_check_breaches=True).show()
        )
        if result == AuditDialog.CHECK_BREACHES:
            self._check_all_breaches(reopen_audit=True)
        elif result:
            self._select_entry(result)
        else:
            self._set_status(f"Score de sécurité : {report.score}/100 ({score_label(report.score).lower()}).")

    # ------------------------------------------------ fuites (HIBP)

    def _ask_breach_consent(self) -> bool:
        if self._breach_consent:
            return True
        self._breach_consent = bool(self._run_modal(lambda: ask_confirmation(
            self.root, "Vérifier les fuites en ligne",
            "Hide & Keep va interroger Have I Been Pwned. Seuls les 5 premiers caractères "
            "de l'empreinte SHA-1 de chaque mot de passe sont envoyés : le mot de passe "
            "lui-même ne quitte jamais cet ordinateur.",
            confirm_text="Vérifier",
        )))
        return self._breach_consent

    def _run_breach_check(self, items: list[tuple[str, str]],
                          on_done: Callable[[dict[str, int] | None, str | None], None]) -> None:
        """Lance la vérification dans un fil d'exécution ; ``on_done(résultats, erreur)``."""
        if self._breach_busy:
            self._set_status("Une vérification est déjà en cours.")
            return
        self._breach_busy = True
        session = self._session
        messages: queue.Queue = queue.Queue()
        checker = BreachChecker(self._breach_fetch)

        def worker() -> None:
            try:
                results = checker.count_many(
                    items, progress=lambda done, total: messages.put(("progress", done, total))
                )
                messages.put(("done", results))
            except BreachCheckError as exc:
                messages.put(("error", str(exc)))
            except Exception as exc:  # noqa: BLE001 - remonté à l'utilisateur
                messages.put(("error", f"Erreur inattendue : {exc}"))

        threading.Thread(target=worker, name="hibp-check", daemon=True).start()

        def poll() -> None:
            self._breach_job = None
            if session != self._session:
                self._breach_busy = False
                return
            while True:
                try:
                    message = messages.get_nowait()
                except queue.Empty:
                    break
                if message[0] == "progress" and len(items) > 1:
                    self._set_status(f"Vérification des fuites… {message[1]}/{message[2]}")
                elif message[0] in ("done", "error"):
                    self._breach_busy = False
                    if message[0] == "done":
                        on_done(message[1], None)
                    else:
                        on_done(None, message[1])
                    return
            self._breach_job = self.root.after(80, poll)

        self._breach_job = self.root.after(80, poll)

    def _check_password_breach(self) -> None:
        if not self.vault.is_unlocked or self._var_password is None:
            return
        password = self._var_password.get()
        if not password:
            self._set_status("Saisissez d'abord un mot de passe.", error=True)
            return
        if not self._ask_breach_consent():
            return
        self._breach_var.set("Vérification…")
        self._breach_label.configure(fg=P.TEXT_3)
        entry_id = self._current_entry_id

        def done(results: dict[str, int] | None, error: str | None) -> None:
            if self._breach_var is None:
                return
            if error is not None:
                self._breach_var.set(f"Vérification impossible : {error}")
                self._breach_label.configure(fg=P.AMBER)
                return
            count = results["form"]
            if count:
                self._breach_var.set(
                    f"Vu {count:,} fois dans des fuites. Changez ce mot de passe.".replace(",", "\u202f")
                )
                self._breach_label.configure(fg=P.CORAL)
            else:
                self._breach_var.set("Absent des fuites connues.")
                self._breach_label.configure(fg=P.EMERALD_HI)
            entry = self._entry_by_id.get(entry_id) if entry_id else None
            if entry is not None and entry.password == password:
                if self._breach_counts is None:
                    self._breach_counts = {}
                self._breach_counts[entry.id] = count
                self._refresh_entry_list(select_id=self._current_entry_id)

        self._run_breach_check([("form", password)], done)

    def _check_all_breaches(self, *, reopen_audit: bool = False) -> None:
        if not self.vault.is_unlocked:
            return
        entries = self.vault.list_entries()
        if not entries:
            self._set_status("Le coffre est vide.")
            return
        if not self._ask_breach_consent():
            return
        self._set_status("Vérification des fuites…")

        def done(results: dict[str, int] | None, error: str | None) -> None:
            if error is not None:
                self._set_status(f"Vérification impossible : {error}", error=True)
                return
            self._breach_counts = dict(results or {})
            leaked = sum(1 for count in self._breach_counts.values() if count)
            self._refresh_entry_list(select_id=self._current_entry_id)
            self._set_status(
                f"{leaked} mot(s) de passe trouvé(s) dans des fuites." if leaked
                else "Aucun mot de passe trouvé dans les fuites connues."
            )
            if reopen_audit:
                self.root.after(10, self._open_audit)

        self._run_breach_check([(entry.id, entry.password) for entry in entries], done)

    # ------------------------------------------------- sauvegarde / import

    def _export_backup(self) -> None:
        if not self.vault.is_unlocked:
            return
        entries = self.vault.list_entries()
        if not entries:
            self._set_status("Le coffre est vide : rien à exporter.", error=True)
            return
        stamp = datetime.now().strftime("%Y-%m-%d")

        def ask() -> tuple[str, str | None] | None:
            path = filedialog.asksaveasfilename(
                parent=self.root, title="Exporter une sauvegarde chiffrée",
                defaultextension=BACKUP_EXTENSION,
                initialfile=f"hide-and-keep-{stamp}{BACKUP_EXTENSION}",
                filetypes=[("Sauvegarde Hide & Keep", f"*{BACKUP_EXTENSION}"), ("Tous les fichiers", "*.*")],
            )
            if not path:
                return None
            return path, BackupPasswordDialog(self.root, confirm=True).show()

        answer = self._run_modal(ask)
        if not answer or not answer[1]:
            return
        path, password = answer
        self._set_busy(True)
        try:
            count = export_backup(entries, path, password)
        except BackupError as exc:
            self._set_status(str(exc), error=True)
            return
        finally:
            self._set_busy(False)
        self._set_status(f"Sauvegarde chiffrée exportée ({count} entrée(s)) : {path}")

    def _apply_import(self, items: list[dict[str, object]], source: str) -> ImportResult | None:
        try:
            result = self.vault.import_entries(items)
        except (TamperedVaultError, VaultLockedError) as exc:
            self._lock_with_error(f"Opération interrompue : {exc}")
            return None
        except VaultError as exc:
            self._set_status(str(exc), error=True)
            return None
        self._clear_filters()
        self._refresh_entry_list(select_id=self._current_entry_id)
        details = f"{result.imported} entrée(s) importée(s) depuis {source}"
        if result.duplicates:
            details += f", {result.duplicates} doublon(s) ignoré(s)"
        if result.invalid:
            details += f", {result.invalid} invalide(s) ignorée(s)"
        self._set_status(details + ".")
        return result

    def _import_backup(self) -> None:
        if not self.vault.is_unlocked:
            return

        def ask() -> tuple[str, str | None] | None:
            path = filedialog.askopenfilename(
                parent=self.root, title="Importer une sauvegarde",
                filetypes=[("Sauvegarde Hide & Keep", f"*{BACKUP_EXTENSION}"), ("Tous les fichiers", "*.*")],
            )
            if not path:
                return None
            return path, BackupPasswordDialog(self.root, confirm=False).show()

        answer = self._run_modal(ask)
        if not answer or not answer[1]:
            return
        path, password = answer
        self._set_busy(True)
        try:
            items = read_backup(path, password)
        except BackupError as exc:
            self._run_modal(lambda: show_message(self.root, "Import impossible", str(exc)))
            return
        finally:
            self._set_busy(False)
        self._apply_import(items, "la sauvegarde")

    def _import_csv(self) -> None:
        if not self.vault.is_unlocked:
            return
        path = self._run_modal(lambda: filedialog.askopenfilename(
            parent=self.root, title="Importer un fichier CSV",
            filetypes=[("Fichiers CSV", "*.csv"), ("Tous les fichiers", "*.*")],
        ))
        if not path:
            return
        try:
            items = read_csv_file(path)
        except (OSError, ValueError, csv.Error) as exc:
            self._set_status(f"Lecture du CSV impossible : {exc}", error=True)
            return
        if not items:
            self._set_status("Aucune entrée trouvée dans ce fichier.", error=True)
            return
        if not self._run_modal(lambda: ask_confirmation(
            self.root, "Importer le fichier CSV",
            f"{len(items)} entrée(s) trouvée(s). Formats reconnus : Keeper, Chrome, Firefox, "
            "Bitwarden, LastPass, 1Password.",
            confirm_text="Importer",
        )):
            return
        if self._apply_import(items, "le fichier CSV") is None:
            return
        if self._run_modal(lambda: ask_confirmation(
            self.root, "Supprimer le fichier CSV ?",
            "Ce fichier contient vos mots de passe en clair. Vos entrées sont maintenant "
            "chiffrées dans le coffre.",
            confirm_text="Supprimer le fichier", danger=True,
        )):
            try:
                os.remove(path)
            except OSError as exc:
                self._set_status(f"Suppression du CSV impossible : {exc}", error=True)
                return
            self._set_status(self._status_var.get() + " Fichier CSV supprimé.")

    # -------------------------------------------- changement mot de passe

    def _open_change_password_dialog(self) -> None:
        if not self.vault.is_unlocked:
            return
        state: dict[str, bool] = {}

        def run() -> None:
            dialog = ChangeMasterPasswordDialog(self.root, self.vault)
            state["changed"] = dialog.show()
            state["tampered"] = dialog.tampered

        self._run_modal(run)
        if state.get("tampered"):
            self._lock_with_error("La base a été modifiée pendant l'opération. Coffre verrouillé par précaution.")
        elif state.get("changed"):
            self._set_status("Mot de passe maître changé. Entrées re-chiffrées.")

    # ------------------------------------------------------- raccourcis

    def _shortcut_allowed(self) -> bool:
        return self.vault.is_unlocked and self._modal_depth == 0 and self._tree is not None

    def _shortcut_search(self, _event=None):
        if self._shortcut_allowed() and self._search_entry is not None:
            self._search_entry.focus_set()
            self._search_entry.select_range(0, "end")
            return "break"
        return None

    def _shortcut_new(self, _event=None):
        if self._shortcut_allowed():
            self._new_entry()
            return "break"
        return None

    def _shortcut_lock(self, _event=None):
        if self._shortcut_allowed():
            self._lock()
            return "break"
        return None

    def _shortcut_generate(self, _event=None):
        if self._shortcut_allowed():
            self._open_generator()
            return "break"
        return None

    # -------------------------------------------------- verrouillage

    def _cancel_auto_lock(self) -> None:
        if self._auto_lock_job is not None:
            try:
                self.root.after_cancel(self._auto_lock_job)
            except tk.TclError:
                pass
            self._auto_lock_job = None

    def _reset_auto_lock(self, _event=None) -> None:
        self._cancel_auto_lock()
        if self.vault.is_unlocked and self._modal_depth == 0:
            self._auto_lock_job = self.root.after(AUTO_LOCK_MS, self._auto_lock_fired)

    def _on_user_activity(self, _event=None) -> None:
        if self.vault.is_unlocked and self._modal_depth == 0:
            self._reset_auto_lock()

    def _auto_lock_fired(self) -> None:
        self._auto_lock_job = None
        if self.vault.is_unlocked:
            self._lock(reason="Verrouillé automatiquement après 5 minutes d'inactivité.")

    def _handle_vault_error(self, exc: Exception) -> None:
        if isinstance(exc, (TamperedVaultError, VaultLockedError)):
            self._lock_with_error(str(exc))
        else:
            self._set_status(str(exc), error=True)

    def _wipe_session(self) -> None:
        self._session += 1
        self._cancel_auto_lock()
        self._cancel_totp()
        if self._breach_job is not None:
            try:
                self.root.after_cancel(self._breach_job)
            except tk.TclError:
                pass
            self._breach_job = None
        self._breach_busy = False
        self._breach_counts = None
        self._breach_consent = False
        try:
            self.clipboard.cancel()
        except tk.TclError:
            pass
        self.vault.lock()
        self._entry_by_id = {}
        self._at_risk = frozenset()
        self._weak = frozenset()
        self._totp_cache = ("", None, "")
        self._current_entry_id = None

    def _lock(self, reason: str | None = None) -> None:
        self._wipe_session()
        self._show_unlock_view()
        self._set_status(reason or "Coffre verrouillé.")

    def _lock_with_error(self, message: str) -> None:
        self._wipe_session()
        self._show_unlock_view()
        self._set_unlock_error(message)
        self._set_status("Coffre verrouillé.")

    def _on_close(self) -> None:
        self._wipe_session()
        try:
            self.root.destroy()
        except tk.TclError:
            pass


def main(vault_path: str | Path | None = None) -> None:
    """Lance l'application graphique Hide & Keep."""
    root = tk.Tk()
    HideAndKeepApp(root, vault_path)
    root.mainloop()


if __name__ == "__main__":  # pragma: no cover
    main()
