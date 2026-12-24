from __future__ import annotations

import time

import pytest

tk = pytest.importorskip("tkinter")

from src.clipboard import SecureClipboard


def test_copy_sets_clipboard_and_auto_clears(root):
    messages: list[str] = []
    clipboard = SecureClipboard(root, clear_after_ms=80)
    clipboard.set_status_callback(messages.append)

    clipboard.copy("S3cr3t-Value!")
    assert root.clipboard_get() == "S3cr3t-Value!"
    assert any("Copié" in message for message in messages)

    time.sleep(0.12)
    root.update()
    with pytest.raises(tk.TclError):
        root.clipboard_get()
    assert "Presse-papiers effacé." in messages


def test_auto_clear_does_not_overwrite_user_content(root):
    clipboard = SecureClipboard(root, clear_after_ms=80)
    clipboard.copy("valeur-secrete")

    # L'utilisateur copie autre chose entre-temps.
    root.clipboard_clear()
    root.clipboard_append("contenu-utilisateur")
    root.update()

    time.sleep(0.12)
    root.update()
    assert root.clipboard_get() == "contenu-utilisateur"


def test_cancel_clears_immediately_only_if_ours(root):
    clipboard = SecureClipboard(root, clear_after_ms=60_000)
    clipboard.copy("secret")
    clipboard.cancel()
    with pytest.raises(tk.TclError):
        root.clipboard_get()

    # Si le presse-papiers appartient à quelqu'un d'autre, cancel ne l'efface pas.
    clipboard.copy("secret-2")
    root.clipboard_clear()
    root.clipboard_append("autre")
    root.update()
    clipboard.cancel()
    assert root.clipboard_get() == "autre"


def test_copy_rejects_empty_text_and_invalid_delay(root):
    clipboard = SecureClipboard(root)
    with pytest.raises(ValueError):
        clipboard.copy("")
    with pytest.raises(ValueError):
        SecureClipboard(root, clear_after_ms=0)
    # clear_if_ours sans copie ne fait rien.
    clipboard.clear_if_ours()
