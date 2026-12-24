"""Copie sécurisée dans le presse-papiers avec effacement automatique."""

from __future__ import annotations

import hashlib
import tkinter as tk
from typing import Callable


class SecureClipboard:
    """Copie une valeur dans le presse-papiers Tk puis l'efface après délai.

    Le contenu n'est effacé que s'il est toujours celui que l'application
    vient de copier (comparaison par empreinte SHA-256), afin de ne pas écraser
    ce que l'utilisateur aurait copié entre-temps.
    """

    DEFAULT_CLEAR_AFTER_MS = 20_000

    def __init__(
        self,
        widget: tk.Misc,
        clear_after_ms: int = DEFAULT_CLEAR_AFTER_MS,
    ) -> None:
        if clear_after_ms <= 0:
            raise ValueError("Le délai d'effacement doit être positif.")
        self._widget = widget
        self._clear_after_ms = clear_after_ms
        self._after_id: str | None = None
        self._digest: bytes | None = None
        self._on_status: Callable[[str], None] | None = None

    @property
    def clear_after_seconds(self) -> int:
        return max(1, round(self._clear_after_ms / 1000))

    def set_status_callback(self, callback: Callable[[str], None] | None) -> None:
        """Fonction appelée pour informer l'interface (copie, effacement)."""
        self._on_status = callback

    def _notify(self, message: str) -> None:
        if self._on_status is not None:
            try:
                self._on_status(message)
            except tk.TclError:
                pass

    def _cancel_timer(self) -> None:
        if self._after_id is not None:
            try:
                self._widget.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None

    def copy(self, text: str) -> None:
        """Copie ``text`` et programme son effacement automatique."""
        if not isinstance(text, str) or not text:
            raise ValueError("Aucun contenu à copier.")
        self._cancel_timer()
        self._widget.clipboard_clear()
        self._widget.clipboard_append(text)
        # Force la mise à jour du presse-papiers OS avant de rendre la main.
        self._widget.update_idletasks()
        self._digest = hashlib.sha256(text.encode("utf-8")).digest()
        self._after_id = self._widget.after(
            self._clear_after_ms, self.clear_if_ours
        )
        self._notify(
            "Copié dans le presse-papiers — effacement automatique dans "
            f"{self.clear_after_seconds} s."
        )

    def clear_if_ours(self) -> None:
        """Efface le presse-papiers si son contenu est encore le nôtre."""
        self._after_id = None
        digest = self._digest
        self._digest = None
        if digest is None:
            return
        try:
            current = self._widget.clipboard_get()
        except tk.TclError:
            return
        if hashlib.sha256(current.encode("utf-8")).digest() == digest:
            try:
                self._widget.clipboard_clear()
                self._widget.update_idletasks()
            except tk.TclError:
                return
            self._notify("Presse-papiers effacé.")

    def cancel(self) -> None:
        """Annule le minuteur et efface immédiatement la valeur si elle est encore là."""
        self._cancel_timer()
        self.clear_if_ours()
